//! Native Execution Backend (`APPINE_NATIVE_EXEC=auto|1|0`, default `auto`).
//!
//! Reuses Appine's Rust `core/kernel` (VFS, FDs, pipes, sockets, procfs, signals, process tree)
//! while executing unmodified ARM64 Linux binaries natively inside a freestanding Bionic-free
//! static-PIE helper (`libappine_native_guest.so`) with IP-filtered stacked `seccomp-bpf`
//! (`SECCOMP_RET_TRAP` for `pc < 0x40_0000_0000`), load-time Fast-SVC trampoline rewriting, and
//! adaptive short-spin-then-futex shared-memory RPC.

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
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
const NATIVE_SHM_VERSION: u32 = 4;
const NATIVE_MAX_SLOTS: usize = 128;

const GUEST_VA_MIN: u64 = 0x0000_010000;
pub(crate) const GUEST_VA_LIMIT: u64 = 0x40_0000_0000;
pub(crate) const ET_DYN_BASE: u64 = 0x04_0000_0000;
pub(crate) const MMAP_FLOOR: u64 = 0x08_0000_0000;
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
const RPC_UNMAP_NOTIFY: u32 = 8;
const RPC_RELEASE_HOLD: u32 = 9;
const RPC_MREMAP_NOTIFY: u32 = 10;
const RPC_FP_SYNCED: u32 = 11;

const ACT_RESUME: u32 = 1;
const ACT_EXIT_THREAD: u32 = 2;
const ACT_EXIT_GROUP: u32 = 3;
const ACT_MAP_FD: u32 = 4;
const ACT_MAP_ANON: u32 = 5;
const ACT_CLONE_THREAD: u32 = 6;
const ACT_FORK_PROC: u32 = 7;
const ACT_DELIVER_SIG: u32 = 8;
const ACT_SIGRETURN: u32 = 9;
const ACT_UNMAP: u32 = 10;
const ACT_MLOCK_OP: u32 = 11;
const ACT_FETCH_FP: u32 = 12;

const REGS_VALID_NONE: u32 = 0;
const REGS_VALID_FULL: u32 = 1;
const REGS_VALID_GPRS: u32 = 2;

const DELIVER_SIG_KEEP_LIVE_FP: u32 = 1 << 0;

pub(crate) const SYS_MLOCK: u32 = 228;
pub(crate) const SYS_MUNLOCK: u32 = 229;
pub(crate) const SYS_MLOCKALL: u32 = 230;
pub(crate) const SYS_MUNLOCKALL: u32 = 231;
pub(crate) const SYS_MLOCK2: u32 = 284;

const HDR_FLAG_NO_LOCAL_SYSCALLS: u32 = 1 << 0;
const HDR_FLAG_TIME_NS_OFFSETS: u32 = 1 << 1;
const HDR_FLAG_KERNEL_FUTEX: u32 = 1 << 2;
const HDR_FLAG_READ_IMPLIES_EXEC: u32 = 1 << 3;
const HDR_FLAG_MDWE: u32 = 1 << 4;
const HDR_FLAG_MCL_FUTURE: u32 = 1 << 5;

const MAP_FD_FLAG_PINNED: u32 = 1 << 8;
const MAP_FD_FLAG_ACK_VA: u32 = 1 << 9;
const MAP_FD_FLAG_NO_REWRITE: u32 = 1 << 10;
const MAP_FD_FLAG_EXEC_MEMFD: u32 = 1 << 11;
const MAP_FD_FLAG_NO_WRITE: u32 = 1 << 12;
const MAP_FD_FLAG_NO_EXEC: u32 = 1 << 13;
const MAP_FD_FLAG_PATCHED_EXEC: u32 = 1 << 14;

const FORK_OPT_FAST_RESUME: u32 = 1 << 0;
const FORK_RESUME_SET_SP: u32 = 1 << 0;
const FORK_RESUME_SET_TLS: u32 = 1 << 1;

pub(crate) const NATIVE_INLINE_PATH_MAX: usize = 256;
pub(crate) const NATIVE_FAST_OUT_MAX: usize = 512;
const NATIVE_INLINE_IN_MAX: usize = 16384;
pub(crate) const NATIVE_INLINE_OUT_MAX: usize = 32768;
const _: () = assert!(crate::pipe::PIPE_BUF <= NATIVE_INLINE_IN_MAX);
const _: () = assert!(crate::pipe::PIPE_BUF <= NATIVE_INLINE_OUT_MAX);
const NATIVE_INLINE_MAX_SLICES: usize = 4;
const INLINE_FLAG_PATH_VALID: u32 = 1 << 0;
const REPLY_FLAG_INLINE_OUT: u32 = 1 << 0;
const INLINE_OUT_CAP_PROBED: u32 = 0;
const INLINE_OUT_CAP_STATELESS: u32 = 1 << 0;
const INLINE_OUT_CAP_MT_NONSTREAM: u32 = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct NativeInlineSlice {
    pub(crate) va: u64,
    pub(crate) off: u16,
    pub(crate) len: u16,
    flags: u32,
}

impl NativeInlineSlice {
    #[inline]
    const fn new(va: u64, off: u16, len: u16) -> Self {
        Self {
            va,
            off,
            len,
            flags: 0,
        }
    }

    #[cfg(test)]
    #[inline]
    const fn cap(va: u64, len: u16) -> Self {
        Self::cap_with_flags(va, len, INLINE_OUT_CAP_PROBED)
    }

    #[inline]
    const fn cap_with_flags(va: u64, len: u16, flags: u32) -> Self {
        Self {
            va,
            off: 0,
            len,
            flags,
        }
    }

    #[inline]
    pub(crate) fn is_stateless_out_cap(self) -> bool {
        self.flags & INLINE_OUT_CAP_STATELESS != 0
    }

    #[inline]
    pub(crate) fn is_mt_nonstream_out_cap(self) -> bool {
        self.flags & INLINE_OUT_CAP_MT_NONSTREAM != 0
    }

    #[inline]
    fn is_probed_out_cap(self) -> bool {
        self.flags == INLINE_OUT_CAP_PROBED
    }

    #[inline]
    pub(crate) fn remaining_from(self, addr: u64) -> usize {
        let Some(off) = addr
            .checked_sub(self.va)
            .and_then(|o| usize::try_from(o).ok())
        else {
            return 0;
        };
        usize::from(self.len).saturating_sub(off)
    }

    #[inline]
    pub(crate) fn offset_of(self, addr: u64, len: usize) -> Option<usize> {
        let off = usize::try_from(addr.checked_sub(self.va)?).ok()?;
        off.checked_add(len)
            .filter(|&end| end <= usize::from(self.len))?;
        Some(off)
    }

    #[inline]
    fn is_valid_in(self) -> bool {
        let off = usize::from(self.off);
        let len = usize::from(self.len);
        len != 0
            && is_valid_inline_va(self.va, len)
            && off
                .checked_add(len)
                .is_some_and(|end| end <= NATIVE_INLINE_IN_MAX)
    }

    #[inline]
    fn is_valid_out_cap(self) -> bool {
        let len = usize::from(self.len);
        len != 0 && len <= NATIVE_INLINE_OUT_MAX && is_valid_inline_va(self.va, len)
    }
}

/// Host-owned staging state for one native `RPC_SYSCALL`, populated from untrusted shared memory
/// once on RPC entry via [`SlotRef::load_inline_io`] and written back via
/// [`SlotRef::write_inline_out`] on `ACT_RESUME`.
///
/// Keeping both slice metadata and byte buffers in host-private memory eliminates shared-memory
/// TOCTOU and avoids creating `&[u8]` / `&mut [u8]` references over `MAP_SHARED` guest memory.
/// `in_buf` and `out_buf` grow lazily up to `NATIVE_INLINE_IN_MAX` / `NATIVE_INLINE_OUT_MAX`
/// and retain capacity across syscalls on warm threads so short-lived processes never zero or
/// allocate 48 KiB buffers they do not use.
pub(crate) struct NativeInlineIo {
    pub(crate) in_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub(crate) out_caps: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub(crate) out_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    pub(crate) in_buf: Vec<u8>,
    pub(crate) out_buf: Vec<u8>,
    pub(crate) flush_fault: Option<Errno>,
    pub(crate) out_used: u16,
    pub(crate) in_cnt: u8,
    pub(crate) out_cap_cnt: u8,
    pub(crate) out_cnt: u8,
    pub(crate) allow_mt_nonstream: bool,
}

impl Default for NativeInlineIo {
    fn default() -> Self {
        Self {
            in_cnt: 0,
            out_cap_cnt: 0,
            out_cnt: 0,
            out_used: 0,
            allow_mt_nonstream: false,
            flush_fault: None,
            in_slices: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            out_caps: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            out_slices: [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES],
            in_buf: Vec::new(),
            out_buf: Vec::new(),
        }
    }
}

impl NativeInlineIo {
    pub(crate) fn clear_all(&mut self) {
        self.in_cnt = 0;
        self.out_cap_cnt = 0;
        self.out_cnt = 0;
        self.out_used = 0;
        self.in_buf.clear();
        self.out_buf.clear();
        self.allow_mt_nonstream = false;
        self.flush_fault = None;
    }

    pub(crate) fn clear_staged(&mut self) {
        self.out_cnt = 0;
        self.out_used = 0;
        self.out_buf.clear();
    }

    /// Drops guest-probed output capabilities across a multi-threaded `Cx::unlocked` BKL release
    /// while preserving stateless caps (and MT non-stream caps while `allow_mt_nonstream` is set).
    pub(crate) fn invalidate_unlocked_mt_caps(&mut self) {
        let mut keep = 0usize;
        for i in 0..usize::from(self.out_cap_cnt) {
            let cap = self.out_caps[i];
            let retain = cap.is_stateless_out_cap()
                || (self.allow_mt_nonstream && cap.is_mt_nonstream_out_cap());
            if retain {
                self.out_caps[keep] = cap;
                keep += 1;
            }
        }
        self.out_cap_cnt = keep as u8;
    }

    pub(crate) fn try_read(&self, addr: u64, dst: &mut [u8]) -> bool {
        if dst.is_empty() {
            return false;
        }
        for s in &self.in_slices[..usize::from(self.in_cnt)] {
            if let Some(off) = s.offset_of(addr, dst.len()) {
                let start = usize::from(s.off) + off;
                dst.copy_from_slice(&self.in_buf[start..start + dst.len()]);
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
        let allow_mt = self.allow_mt_nonstream;
        let covered = self.out_caps[..usize::from(self.out_cap_cnt)]
            .iter()
            .any(|c| {
                (!c.is_mt_nonstream_out_cap() || allow_mt)
                    && c.offset_of(addr, data.len()).is_some()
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
                self.out_buf.extend_from_slice(data);
                last.len = (usize::from(last.len) + data.len()) as u16;
                self.out_used = next_used as u16;
                return true;
            }
        }
        if usize::from(self.out_cnt) >= NATIVE_INLINE_MAX_SLICES {
            return false;
        }
        self.out_buf.extend_from_slice(data);
        self.out_slices[usize::from(self.out_cnt)] =
            NativeInlineSlice::new(addr, used as u16, data.len() as u16);
        self.out_cnt += 1;
        self.out_used = next_used as u16;
        true
    }
}

#[inline]
fn is_valid_inline_va(va: u64, len: usize) -> bool {
    va >= GUEST_VA_MIN && check_guest_va_range(va, len).is_ok()
}

fn clear_task_inline_io(task: &Task) {
    if let Some(io) = task.native_inline_io.borrow_mut().as_mut() {
        io.clear_all();
    }
}

struct InlineIoGuard<'a>(&'a Task);

impl Drop for InlineIoGuard<'_> {
    fn drop(&mut self) {
        self.0.native_inline_active.set(false);
    }
}

const BOOT_GO_FLAG_FAST_SVC: u32 = 1 << 0;
const BOOT_MAP_FLAG_DIRECT: u32 = 1 << 1;
const BOOT_MAP_FLAG_EXEC_MEMFD: u32 = 1 << 2;
const BOOT_MAP_FLAG_VVAR: u32 = 1 << 3;
const BOOT_MAP_FLAG_VDSO: u32 = 1 << 4;
const BOOT_MAP_FLAG_PATCHED_EXEC: u32 = 1 << 5;
const BOOT_MAP_FLAG_VDSO_PATCHED: u32 = 1 << 6;

const ZYGOTE_PREMAP_FLAG_VDSO_PATCHED: u32 = 1 << 0;

const NATIVE_FAST_SVC_PTR_OFF: u64 = 64;
const NATIVE_VDSO_STUBS_OFF: u64 = 128;
const NATIVE_VDSO_RET_PCS_OFF: u64 = 256;
const FAST_SVC_PIC_ISLAND_MAGIC: u64 = 0x4953_4c44_5049_4331;
const FAST_SVC_PIC_ISLAND_DELTA: i64 = -(32 << 20);
const FAST_SVC_PIC_MAX_SEG_BYTES: u64 = 60 << 20;
const FAST_SVC_PIC_MAX_TAIL_SLACK_BYTES: u64 = 16 << 20;
const FAST_SVC_PIC_DISPATCH_OFF: u64 = 64;
const FAST_SVC_PIC_STUBS_OFF: u64 = 128;
const FAST_SVC_MAX_PATCH_SITES: usize = 2048;

#[repr(C)]
#[derive(Clone, Copy)]
struct FastSvcPicIslandHdr {
    magic: u64,
    table_off: u64,
    count: u64,
    island_delta: i64,
    seg_len: u64,
    island_len: u64,
    _pad: [u64; 2],
}

const _: () = assert!(std::mem::size_of::<FastSvcPicIslandHdr>() == 64);
const _: () = assert!(std::mem::offset_of!(FastSvcPicIslandHdr, table_off) == 8);
const _: () = assert!(SIGRET_STUB_VA == 0x3f_f800_0000);
const _: () = assert!(NATIVE_FAST_SVC_PTR_OFF == 64);
const _: () = assert!(NATIVE_VDSO_STUBS_OFF == 128);
const _: () = assert!(NATIVE_VDSO_RET_PCS_OFF == 256);

/// 14-instruction (56 B <= 64 B) position-independent Fast-SVC island dispatch placed at
/// `island_va + 0x40`. Computes `ret_pc = island_va + rel_ret_table[i]` without touching `NZCV`
/// or any GPR other than `x16`/`x17`, then branches to `*(SIGRET_STUB_VA + 64)`
/// (`&native_fast_svc_entry`).
const FAST_SVC_PIC_DISPATCH_INSNS: [u32; 14] = [
    0x10ff_fe10, // +0x40: adr  x16, -0x40              (x16 = island_va)
    0xcb10_03d1, // +0x44: sub  x17, x30, x16           (x17 = 0x80 + i * 32 + 16)
    0xd102_0231, // +0x48: sub  x17, x17, #0x80         (x17 = i * 32 + 16)
    0xd345_fe31, // +0x4c: lsr  x17, x17, #5            (x17 = i)
    0xf940_0610, // +0x50: ldr  x16, [x16, #8]          (x16 = hdr.table_off)
    0x8b11_0e11, // +0x54: add  x17, x16, x17, lsl #3   (x17 = table_off + i * 8)
    0x10ff_fd50, // +0x58: adr  x16, -0x58              (x16 = island_va)
    0xf871_6a11, // +0x5c: ldr  x17, [x16, x17]         (x17 = rel_ret_table[i])
    0x8b11_0211, // +0x60: add  x17, x16, x17           (x17 = site_va + 4)
    0xf900_0ff1, // +0x64: str  x17, [sp, #24]          ([sp + 24] = ret_pc)
    0xd2c0_07f0, // +0x68: movz x16, #0x3f, lsl #32     (x16 = 0x3f_0000_0000)
    0xf2bf_0010, // +0x6c: movk x16, #0xf800, lsl #16   (x16 = SIGRET_STUB_VA)
    0xf940_2210, // +0x70: ldr  x16, [x16, #64]         (x16 = &native_fast_svc_entry)
    0xd61f_0200, // +0x74: br   x16
];

/// 32-byte per-site Fast-SVC stub template (mirrors `fast_svc_stub_template_start` in
/// `guest_asm.S`, preserving a 128-byte stack red zone via `sub sp, sp, #160`).
const FAST_SVC_STUB_TEMPLATE_INSNS: [u32; 8] = [
    0xd102_83ff, // +0:  sub  sp, sp, #160
    0xa900_7bf0, // +4:  stp  x16, x30, [sp]
    0xf900_0bf1, // +8:  str  x17, [sp, #16]
    0xd503_201f, // +12: nop  (patched -> bl dispatch)
    0xf940_0bf1, // +16: ldr  x17, [sp, #16]
    0xa940_7bf0, // +20: ldp  x16, x30, [sp]
    0x9102_83ff, // +24: add  sp, sp, #160
    0xd503_201f, // +28: nop  (patched -> b site_va + 4)
];

const BOOT_CMD_MAP_SEG: u32 = 1;
const BOOT_CMD_MAP_STACK: u32 = 2;
const BOOT_CMD_GO: u32 = 3;
const BOOT_CMD_ATTACH_SHM: u32 = 4;

const BOOT_BATCH_MAX_MSGS: usize = 68;
const BOOT_BATCH_MAX_FDS: usize = 64;
const BOOT_FD_NONE: u64 = 0xffff_ffff;
const BOOT_INLINE_STACK_MAX: usize = NATIVE_INLINE_IN_MAX + NATIVE_INLINE_OUT_MAX;

const ZYGOTE_MAGIC: u32 = 0x4150_5A47;
const ZYGOTE_CMD_SPAWN: u32 = 1;
const ZYGOTE_CMD_PREMAP_VDSO: u32 = 2;
const ZYGOTE_CMD_FORK_SPARE: u32 = 3;

const UNRESTRICTED_MAX_NATIVE_PROCS: usize = 2048;
/// Conservative steady-state native helper cap on stock Android 12+ where ActivityManager's
/// Phantom Process Killer enforces a global `max_phantom_processes = 32` child-process ceiling.
const ANDROID_PHANTOM_MAX_NATIVE_PROCS: usize = 16;
/// First Android API level (Android 12) that enforces the Phantom Process Killer.
#[cfg(any(target_os = "android", test))]
const ANDROID_PHANTOM_KILLER_MIN_SDK: u32 = 31;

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
struct ZygoteReq {
    magic: u32,
    cmd: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ZygoteResp {
    child_pid: i32,
    err: i32,
}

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
struct ZygotePremapReq {
    magic: u32,
    cmd: u32,
    vvar_base: u64,
    vvar_len: u64,
    vdso_base: u64,
    vdso_len: u64,
    vdso_filesz: u64,
    vdso_clock_offs: [u32; 3],
    vdso_flags: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ZygotePremapResp {
    err: i32,
    memfd_exec_blocked: u32,
    hello: BootHello,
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
    ctrl_rx_seq: AtomicU32,
    ctrl_rx_wait: AtomicU32,
    memfd_exec_blocked: AtomicU32,
    hdr_flags: AtomicU32,
    unmap_tx_seq: AtomicU32,
    release_mem_seq: AtomicU32,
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
    regs_valid: u32,
    reply_flags: u32,
    _pad0_u64: u64,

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
    _pad_cl7: u32,
    _pad1: u32,
    _align_v: u64,
    v: [u64; 64],
    last_map_seq: AtomicU64,
    last_map_va: u64,
    last_map_len: u64,
    last_map_commit_seq: u64,
    _pad2: [u64; 2],

    inline_in_cnt: u8,
    inline_out_cap_cnt: u8,
    inline_out_cnt: u8,
    _pad_inline0: u8,
    inline_flags: u32,
    inline_path_len: u16,
    _pad_inline1: [u8; 6],
    inline_in_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    inline_out_caps: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    inline_out_slices: [NativeInlineSlice; NATIVE_INLINE_MAX_SLICES],
    _pad_inline2: [u8; 48],
    inline_path: [u8; NATIVE_INLINE_PATH_MAX],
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
const _: () = assert!(std::mem::offset_of!(NativeSlot, regs_valid) == 48);
const _: () = assert!(std::mem::offset_of!(NativeSlot, reply_flags) == 52);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_in_cnt) == 1024);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_flags) == 1028);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_path_len) == 1032);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_in_slices) == 1040);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_out_caps) == 1104);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_out_slices) == 1168);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_path) == 1280);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_in) == 1536);
const _: () = assert!(std::mem::offset_of!(NativeSlot, inline_out) == 17920);
const _: () = assert!(
    std::mem::offset_of!(NativeSlot, inline_out)
        == std::mem::offset_of!(NativeSlot, inline_in) + NATIVE_INLINE_IN_MAX
);
const _: () = assert!(BOOT_INLINE_STACK_MAX == 49152);
const _: () = assert!(std::mem::size_of::<NativeSlot>() == 50688);
const _: () = assert!(std::mem::size_of::<BootHello>() == 48);
const _: () = assert!(std::mem::size_of::<BootMsg>() == 56);
const _: () = assert!(std::mem::size_of::<ZygoteReq>() == 8);
const _: () = assert!(std::mem::size_of::<ZygoteResp>() == 8);
const _: () = assert!(std::mem::size_of::<ZygotePremapReq>() == 64);
const _: () = assert!(std::mem::size_of::<ZygotePremapResp>() == 56);

// ---- Global native backend state ----

static ACTIVE_PROCS: AtomicUsize = AtomicUsize::new(0);
static HOST_HWCAP: AtomicU64 = AtomicU64::new(0);
static HOST_HWCAP2: AtomicU64 = AtomicU64::new(0);
static MEMFD_EXEC_BLOCKED: AtomicBool = AtomicBool::new(false);

// ---- Persistent sealed memfd cache for unpatched PROT_EXEC shared-library segments ----

const EXEC_CACHE_MAX_ENTRIES: usize = 512;
const EXEC_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const EXEC_CACHE_MAX_SEG_BYTES: u64 = 384 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    file_size: u64,
}

impl FileIdentity {
    fn from_fd(host_fd: RawFd) -> Result<Self, Errno> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(host_fd, &mut st) } != 0 {
            return Err(last_errno(libc::EBADF));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(Errno::EINVAL);
        }
        #[allow(clippy::unnecessary_cast)]
        Ok(Self {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            mtime_sec: st.st_mtime as i64,
            mtime_nsec: st.st_mtime_nsec as i64,
            ctime_sec: st.st_ctime as i64,
            ctime_nsec: st.st_ctime_nsec as i64,
            file_size: st.st_size.max(0) as u64,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ExecCacheMode {
    Unpatched,
    Patched { scan_off: u64, scan_len: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ExecCacheKey {
    file: FileIdentity,
    seg_off: u64,
    seg_len: u64,
    copy_len: u64,
    mode: ExecCacheMode,
}

#[derive(Debug, Clone)]
struct ExecMemfd {
    fd: Arc<OwnedFd>,
    /// Page-aligned PIC Fast-SVC island length appended at `[seg_len..seg_len + island_len)`,
    /// or `0` when the sealed memfd carries no island (unpatched or 0 patchable `svc #0` sites).
    island_len: u64,
}

struct ExecCacheEntry {
    entry: ExecMemfd,
    bytes: u64,
    last_use: u64,
}

struct ExecMemfdCache {
    entries: HashMap<ExecCacheKey, ExecCacheEntry>,
    max_entries: usize,
    max_bytes: u64,
    total_bytes: u64,
    clock: u64,
    #[cfg(test)]
    hits: u64,
    #[cfg(test)]
    misses: u64,
}

impl ExecMemfdCache {
    fn new(max_entries: usize, max_bytes: u64) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            max_bytes,
            total_bytes: 0,
            clock: 0,
            #[cfg(test)]
            hits: 0,
            #[cfg(test)]
            misses: 0,
        }
    }

    fn key_for_identity_with_page_size(
        file: FileIdentity,
        seg_off: u64,
        seg_len: u64,
        page_size: u64,
    ) -> Result<(ExecCacheKey, u64), Errno> {
        if page_size < PAGE_SIZE
            || !page_size.is_power_of_two()
            || !seg_off.is_multiple_of(page_size)
        {
            return Err(Errno::EINVAL);
        }
        let aligned = seg_len
            .checked_next_multiple_of(page_size)
            .filter(|&l| l > 0 && l <= EXEC_CACHE_MAX_SEG_BYTES)
            .ok_or(Errno::EINVAL)?;
        // Require every mapped page to overlap the backing file so we never allocate or cache
        // zero-filled past-EOF pages (leaving past-EOF mappings to the uncached fallback path).
        let file_pages_end = file
            .file_size
            .checked_next_multiple_of(page_size)
            .ok_or(Errno::EINVAL)?;
        let seg_end = seg_off.checked_add(aligned).ok_or(Errno::EINVAL)?;
        if seg_off >= file.file_size || seg_end > file_pages_end {
            return Err(Errno::EINVAL);
        }
        // Linux mmap(2) maps whole pages up to EOF and zero-fills only past file_size.
        let copy_len = aligned.min(file.file_size - seg_off);
        let key = ExecCacheKey {
            file,
            seg_off,
            seg_len: aligned,
            copy_len,
            mode: ExecCacheMode::Unpatched,
        };
        Ok((key, copy_len))
    }

    fn key_for_with_page_size(
        host_fd: RawFd,
        seg_off: u64,
        seg_len: u64,
        page_size: u64,
    ) -> Result<(ExecCacheKey, u64), Errno> {
        let file = FileIdentity::from_fd(host_fd)?;
        Self::key_for_identity_with_page_size(file, seg_off, seg_len, page_size)
    }

    fn key_for(host_fd: RawFd, seg_off: u64, seg_len: u64) -> Result<(ExecCacheKey, u64), Errno> {
        Self::key_for_with_page_size(host_fd, seg_off, seg_len, host_page_size())
    }

    fn key_for_patched_identity_with_page_size(
        file: FileIdentity,
        seg_off: u64,
        seg_len: u64,
        scan_off: u64,
        scan_len: u64,
        page_size: u64,
    ) -> Result<(ExecCacheKey, u64), Errno> {
        if page_size < PAGE_SIZE
            || !page_size.is_power_of_two()
            || !seg_off.is_multiple_of(page_size)
            || scan_off < seg_off
            || (scan_off - seg_off) & 3 != 0
        {
            return Err(Errno::EINVAL);
        }
        let aligned = seg_len
            .checked_next_multiple_of(page_size)
            .filter(|&l| l > 0 && l <= FAST_SVC_PIC_MAX_SEG_BYTES)
            .ok_or(Errno::EINVAL)?;
        if seg_off >= file.file_size {
            return Err(Errno::EINVAL);
        }
        let file_pages_end = file
            .file_size
            .checked_next_multiple_of(page_size)
            .ok_or(Errno::EINVAL)?;
        // Dynamic linkers (`ld-linux`/`ld-musl`) reserve the full `.text`+gap+`.data`/`.bss`
        // span in their initial `PROT_READ|PROT_EXEC` mmap before overlaying `.data` via
        // `MAP_FIXED`, so allow bounded sparse zero tail up to `FAST_SVC_PIC_MAX_TAIL_SLACK_BYTES`.
        let max_span = file_pages_end
            .saturating_sub(seg_off)
            .saturating_add(FAST_SVC_PIC_MAX_TAIL_SLACK_BYTES);
        if aligned > max_span {
            return Err(Errno::EINVAL);
        }
        let copy_len = aligned.min(file.file_size - seg_off);
        let max_scan = seg_off.saturating_add(copy_len).saturating_sub(scan_off);
        let clamped_scan_len = scan_len.min(max_scan);
        let key = ExecCacheKey {
            file,
            seg_off,
            seg_len: aligned,
            copy_len,
            mode: ExecCacheMode::Patched {
                scan_off,
                scan_len: clamped_scan_len,
            },
        };
        Ok((key, copy_len))
    }

    fn key_for_patched_with_page_size(
        host_fd: RawFd,
        seg_off: u64,
        seg_len: u64,
        scan_off: u64,
        scan_len: u64,
        page_size: u64,
    ) -> Result<(ExecCacheKey, u64), Errno> {
        let file = FileIdentity::from_fd(host_fd)?;
        Self::key_for_patched_identity_with_page_size(
            file, seg_off, seg_len, scan_off, scan_len, page_size,
        )
    }

    fn key_for_patched(
        host_fd: RawFd,
        seg_off: u64,
        seg_len: u64,
        scan_off: u64,
        scan_len: u64,
    ) -> Result<(ExecCacheKey, u64), Errno> {
        Self::key_for_patched_with_page_size(
            host_fd,
            seg_off,
            seg_len,
            scan_off,
            scan_len,
            host_page_size(),
        )
    }

    fn get_locked(&mut self, key: &ExecCacheKey) -> Option<ExecMemfd> {
        if let Some(entry) = self.entries.get_mut(key) {
            self.clock += 1;
            entry.last_use = self.clock;
            #[cfg(test)]
            {
                self.hits += 1;
            }
            return Some(entry.entry.clone());
        }
        None
    }

    fn insert_locked(&mut self, key: ExecCacheKey, item: ExecMemfd, bytes: u64) -> ExecMemfd {
        if let Some(existing) = self.entries.get_mut(&key) {
            self.clock += 1;
            existing.last_use = self.clock;
            return existing.entry.clone();
        }
        #[cfg(test)]
        {
            self.misses += 1;
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries
                || self.total_bytes.saturating_add(bytes) > self.max_bytes)
        {
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_use)
                .map(|(&k, _)| k)
                && let Some(removed) = self.entries.remove(&victim)
            {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            } else {
                break;
            }
        }
        if bytes <= self.max_bytes && self.max_entries > 0 {
            self.clock += 1;
            self.total_bytes += bytes;
            self.entries.insert(
                key,
                ExecCacheEntry {
                    entry: item.clone(),
                    bytes,
                    last_use: self.clock,
                },
            );
        }
        item
    }

    #[cfg(test)]
    fn get_or_create_with_page_size(
        &mut self,
        host_fd: RawFd,
        seg_off: u64,
        seg_len: u64,
        page_size: u64,
    ) -> Result<Arc<OwnedFd>, Errno> {
        let (key, copy_len) = Self::key_for_with_page_size(host_fd, seg_off, seg_len, page_size)?;
        if let Some(hit) = self.get_locked(&key) {
            return Ok(hit.fd);
        }
        let mfd = ExecMemfd {
            fd: Arc::new(build_sealed_exec_memfd(
                host_fd,
                seg_off,
                copy_len,
                key.seg_len,
            )?),
            island_len: 0,
        };
        Ok(self.insert_locked(key, mfd, key.seg_len).fd)
    }

    #[cfg(test)]
    fn get_or_create_patched_with_page_size(
        &mut self,
        host_fd: RawFd,
        seg_off: u64,
        seg_len: u64,
        scan_off: u64,
        scan_len: u64,
        page_size: u64,
    ) -> Result<ExecMemfd, Errno> {
        let (key, copy_len) = Self::key_for_patched_with_page_size(
            host_fd, seg_off, seg_len, scan_off, scan_len, page_size,
        )?;
        if let Some(hit) = self.get_locked(&key) {
            return Ok(hit);
        }
        let ExecCacheMode::Patched {
            scan_off: eff_scan_off,
            scan_len: eff_scan_len,
        } = key.mode
        else {
            unreachable!();
        };
        let item = build_sealed_patched_exec_memfd(
            host_fd,
            seg_off,
            copy_len,
            key.seg_len,
            eff_scan_off,
            eff_scan_len,
            page_size,
        )?;
        let total = key.seg_len.saturating_add(item.island_len);
        Ok(self.insert_locked(key, item, total))
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    #[cfg(test)]
    fn stats(&self) -> (u64, u64, usize, u64) {
        (self.hits, self.misses, self.entries.len(), self.total_bytes)
    }
}

fn create_sized_memfd(total_len: u64) -> Result<OwnedFd, Errno> {
    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"appine-exec-cache".as_ptr(),
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(last_errno(libc::ENOMEM));
    }
    let mfd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
    let size = libc::off_t::try_from(total_len).map_err(|_| Errno::ENOMEM)?;
    loop {
        if unsafe { libc::ftruncate(mfd.as_raw_fd(), size) } == 0 {
            break;
        }
        let err = last_errno(libc::ENOMEM);
        if err != Errno::EINTR {
            return Err(err);
        }
    }
    Ok(mfd)
}

fn pwrite_all_fd(fd: RawFd, off: u64, data: &[u8]) -> Result<(), Errno> {
    let mut written = 0usize;
    while written < data.len() {
        let write_off = off
            .checked_add(written as u64)
            .and_then(|o| libc::off_t::try_from(o).ok())
            .ok_or(Errno::EIO)?;
        let nw = unsafe {
            libc::pwrite(
                fd,
                data[written..].as_ptr().cast(),
                data.len() - written,
                write_off,
            )
        };
        if nw < 0 {
            let err = last_errno(libc::EIO);
            if err == Errno::EINTR {
                continue;
            }
            return Err(err);
        }
        if nw == 0 {
            return Err(Errno::EIO);
        }
        written += nw as usize;
    }
    Ok(())
}

fn seal_exec_memfd(mfd: &OwnedFd) -> Result<(), Errno> {
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(mfd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(last_errno(libc::EIO));
    }
    Ok(())
}

fn build_sealed_exec_memfd(
    host_fd: RawFd,
    seg_off: u64,
    copy_len: u64,
    aligned_len: u64,
) -> Result<OwnedFd, Errno> {
    let mfd = create_sized_memfd(aligned_len)?;
    let mut buf = [0u8; 64 * 1024];
    let mut done = 0u64;
    while done < copy_len {
        let want = (copy_len - done).min(buf.len() as u64) as usize;
        let read_off = seg_off
            .checked_add(done)
            .and_then(|o| libc::off_t::try_from(o).ok())
            .ok_or(Errno::EIO)?;
        let nr = unsafe { libc::pread(host_fd, buf.as_mut_ptr().cast(), want, read_off) };
        if nr < 0 {
            let err = last_errno(libc::EIO);
            if err == Errno::EINTR {
                continue;
            }
            return Err(err);
        }
        if nr == 0 {
            // Backing file was concurrently truncated below `copy_len`: do not poison the cache.
            return Err(Errno::EAGAIN);
        }
        let n = nr as usize;
        pwrite_all_fd(mfd.as_raw_fd(), done, &buf[..n])?;
        done += n as u64;
    }
    seal_exec_memfd(&mfd)?;
    Ok(mfd)
}

#[inline]
fn in_arm64_branch_range(pc: i64, target: i64) -> bool {
    let Some(diff) = target.checked_sub(pc) else {
        return false;
    };
    (diff & 3) == 0 && (-(1i64 << 27)..(1i64 << 27)).contains(&diff)
}

#[inline]
fn encode_arm64_branch(is_bl: bool, pc: i64, target: i64) -> u32 {
    let diff = target.wrapping_sub(pc);
    let imm26 = ((diff >> 2) as u32) & 0x03ff_ffff;
    (if is_bl { 0x9400_0000 } else { 0x1400_0000 }) | imm26
}

/// Parses verified ELF64 LE AArch64 `SHT_PROGBITS | SHF_EXECINSTR` section headers and returns
/// 4-byte-aligned `[rel_lo, rel_hi)` byte offsets relative to `scan_off` intersecting
/// `[scan_off, scan_end)` (mirroring `guest.c::patch_elf_exec_segment_locked`).
fn read_aarch64_elf_exec_sections(
    host_fd: RawFd,
    eh_hint: Option<&[u8]>,
    scan_off: u64,
    scan_end: u64,
) -> Result<Vec<(u64, u64)>, Errno> {
    let mut eh = [0u8; 64];
    if let Some(hint) = eh_hint
        && hint.len() >= 64
    {
        eh.copy_from_slice(&hint[..64]);
    } else if pread_full_or_eof(host_fd, 0, &mut eh)? != eh.len() {
        return Ok(Vec::new());
    }
    if &eh[0..4] != b"\x7fELF" || eh[4] != 2 || eh[5] != 1 {
        return Ok(Vec::new());
    }
    let e_machine = u16::from_le_bytes([eh[18], eh[19]]);
    let e_shoff = u64::from_le_bytes(eh[40..48].try_into().unwrap());
    let e_shentsize = u16::from_le_bytes([eh[58], eh[59]]);
    let e_shnum = u16::from_le_bytes([eh[60], eh[61]]);
    if e_machine != ELF_EM_AARCH64
        || e_shoff == 0
        || e_shentsize != 64
        || e_shnum == 0
        || e_shnum > ELF_MAX_SHNUM
    {
        return Ok(Vec::new());
    }

    let sh_bytes = usize::from(e_shnum) * 64;
    let mut shdrs = vec![0u8; sh_bytes];
    if pread_full_or_eof(host_fd, e_shoff, &mut shdrs)? != sh_bytes {
        return Ok(Vec::new());
    }

    let mut ranges = Vec::new();
    for sh in shdrs.chunks_exact(64) {
        let sh_type = u32::from_le_bytes(sh[4..8].try_into().unwrap());
        let sh_flags = u64::from_le_bytes(sh[8..16].try_into().unwrap());
        let sh_offset = u64::from_le_bytes(sh[24..32].try_into().unwrap());
        let sh_size = u64::from_le_bytes(sh[32..40].try_into().unwrap());
        if sh_type != ELF_SHT_PROGBITS || (sh_flags & ELF_SHF_EXECINSTR) == 0 || sh_size < 4 {
            continue;
        }
        let Some(sh_end) = sh_offset.checked_add(sh_size) else {
            continue;
        };
        let s_lo = sh_offset.max(scan_off);
        let s_hi = sh_end.min(scan_end);
        if s_lo >= s_hi {
            continue;
        }
        let Some(rel_lo) = (s_lo - scan_off).checked_add(3).map(|v| v & !3) else {
            continue;
        };
        let rel_hi = ((s_hi - scan_off) & !3).min(1u64 << 32);
        if rel_lo < rel_hi {
            ranges.push((rel_lo, rel_hi));
        }
    }
    Ok(ranges)
}

/// Scans in-memory segment bytes `[seg_off..seg_off + seg_bytes.len())` across verified ELF64 LE
/// AArch64 `SHT_PROGBITS | SHF_EXECINSTR` sections intersecting `[scan_off..scan_off + scan_len)`,
/// returning patchable `svc #0` byte offsets relative to `seg_off` (mirroring
/// `guest.c::patch_elf_exec_segment_locked`).
fn elf_collect_patchable_svc_sites(
    host_fd: RawFd,
    seg_off: u64,
    seg_bytes: &[u8],
    scan_off: u64,
    scan_len: u64,
) -> Result<Vec<u32>, Errno> {
    if scan_len < 4 || scan_off < seg_off || (scan_off - seg_off) & 3 != 0 {
        return Ok(Vec::new());
    }
    let Some(scan_end) = scan_off.checked_add(scan_len) else {
        return Ok(Vec::new());
    };
    let eh_hint = (seg_off == 0).then_some(seg_bytes);
    let ranges = read_aarch64_elf_exec_sections(host_fd, eh_hint, scan_off, scan_end)?;
    let scan_rel_base = scan_off - seg_off;
    let seg_bytes_len = seg_bytes.len() as u64;
    let mut sites = Vec::new();
    for (rel_lo, rel_hi) in ranges {
        let mut off = rel_lo;
        while off + 4 <= rel_hi && sites.len() < FAST_SVC_MAX_PATCH_SITES {
            let buf_off = scan_rel_base + off;
            if buf_off + 4 > seg_bytes_len {
                break;
            }
            let bi = buf_off as usize;
            let w = u32::from_le_bytes(seg_bytes[bi..bi + 4].try_into().unwrap());
            if w == INSN_SVC0 {
                let skip = off >= 4 && {
                    let prev = u32::from_le_bytes(seg_bytes[bi - 4..bi].try_into().unwrap());
                    is_skip_fast_svc_prev(prev)
                };
                if !skip {
                    sites.push(buf_off as u32);
                }
            }
            off += 4;
        }
        if sites.len() >= FAST_SVC_MAX_PATCH_SITES {
            break;
        }
    }
    Ok(sites)
}

/// Builds a sealed executable `memfd` containing `[0..aligned_len)` (with eligible `svc #0`
/// instructions pre-patched to PC-relative branches targeting `FAST_SVC_PIC_ISLAND_DELTA`) and
/// `[aligned_len..aligned_len + island_len)` (a position-independent Fast-SVC island). If no
/// patchable `svc #0` sites exist, returns an unpatched sealed `memfd` with `island_len == 0`.
fn build_sealed_patched_exec_memfd(
    host_fd: RawFd,
    seg_off: u64,
    copy_len: u64,
    aligned_len: u64,
    scan_off: u64,
    scan_len: u64,
    page_size: u64,
) -> Result<ExecMemfd, Errno> {
    let copy_usize = usize::try_from(copy_len).map_err(|_| Errno::ENOMEM)?;
    let mut seg_bytes = vec![0u8; copy_usize];
    let got = pread_full_or_eof(host_fd, seg_off, &mut seg_bytes)?;
    if got != copy_usize {
        // Backing file was concurrently truncated below `copy_len`: do not poison the cache.
        return Err(Errno::EAGAIN);
    }

    let sites = elf_collect_patchable_svc_sites(host_fd, seg_off, &seg_bytes, scan_off, scan_len)?;
    if sites.is_empty() {
        let mfd = create_sized_memfd(aligned_len)?;
        pwrite_all_fd(mfd.as_raw_fd(), 0, &seg_bytes)?;
        seal_exec_memfd(&mfd)?;
        return Ok(ExecMemfd {
            fd: Arc::new(mfd),
            island_len: 0,
        });
    }

    let site_cnt = sites.len() as u64;
    let table_off = FAST_SVC_PIC_STUBS_OFF + site_cnt * 32;
    let island_len = (table_off + site_cnt * 8)
        .checked_next_multiple_of(page_size)
        .ok_or(Errno::ENOMEM)?;
    let delta = FAST_SVC_PIC_ISLAND_DELTA;

    for (i, &site_off) in sites.iter().enumerate() {
        let site_rel = i64::from(site_off);
        let stub_rel = delta + (FAST_SVC_PIC_STUBS_OFF + (i as u64) * 32) as i64;
        let disp_rel = delta + FAST_SVC_PIC_DISPATCH_OFF as i64;
        if !in_arm64_branch_range(site_rel, stub_rel)
            || !in_arm64_branch_range(stub_rel + 12, disp_rel)
            || !in_arm64_branch_range(stub_rel + 28, site_rel + 4)
        {
            return Err(Errno::ERANGE);
        }
    }

    let island_usize = usize::try_from(island_len).map_err(|_| Errno::ENOMEM)?;
    let mut island_bytes = vec![0u8; island_usize];

    let hdr = FastSvcPicIslandHdr {
        magic: FAST_SVC_PIC_ISLAND_MAGIC,
        table_off,
        count: site_cnt,
        island_delta: delta,
        seg_len: aligned_len,
        island_len,
        _pad: [0; 2],
    };
    let hdr_bytes = unsafe {
        std::slice::from_raw_parts(
            std::ptr::from_ref(&hdr).cast::<u8>(),
            std::mem::size_of::<FastSvcPicIslandHdr>(),
        )
    };
    island_bytes[..hdr_bytes.len()].copy_from_slice(hdr_bytes);

    let disp_base = FAST_SVC_PIC_DISPATCH_OFF as usize;
    for (idx, &insn) in FAST_SVC_PIC_DISPATCH_INSNS.iter().enumerate() {
        let off = disp_base + idx * 4;
        island_bytes[off..off + 4].copy_from_slice(&insn.to_le_bytes());
    }

    let disp_rel = delta + FAST_SVC_PIC_DISPATCH_OFF as i64;
    for (i, &site_off) in sites.iter().enumerate() {
        let site_rel = i64::from(site_off);
        let stub_off = (FAST_SVC_PIC_STUBS_OFF + (i as u64) * 32) as usize;
        let stub_rel = delta + stub_off as i64;
        let mut stub = FAST_SVC_STUB_TEMPLATE_INSNS;
        stub[3] = encode_arm64_branch(true, stub_rel + 12, disp_rel);
        stub[7] = encode_arm64_branch(false, stub_rel + 28, site_rel + 4);
        for (idx, &insn) in stub.iter().enumerate() {
            let off = stub_off + idx * 4;
            island_bytes[off..off + 4].copy_from_slice(&insn.to_le_bytes());
        }

        let rel_ret = (site_rel + 4) - delta;
        let tbl_pos = (table_off + (i as u64) * 8) as usize;
        island_bytes[tbl_pos..tbl_pos + 8].copy_from_slice(&rel_ret.to_le_bytes());

        let branch_to_stub = encode_arm64_branch(false, site_rel, stub_rel);
        let so = site_off as usize;
        seg_bytes[so..so + 4].copy_from_slice(&branch_to_stub.to_le_bytes());
    }

    let total_len = aligned_len.checked_add(island_len).ok_or(Errno::ENOMEM)?;
    let mfd = create_sized_memfd(total_len)?;
    pwrite_all_fd(mfd.as_raw_fd(), 0, &seg_bytes)?;
    pwrite_all_fd(mfd.as_raw_fd(), aligned_len, &island_bytes)?;
    seal_exec_memfd(&mfd)?;
    Ok(ExecMemfd {
        fd: Arc::new(mfd),
        island_len,
    })
}

static EXEC_CACHE: OnceLock<Mutex<ExecMemfdCache>> = OnceLock::new();
static EXEC_CACHE_EPOCH: AtomicU64 = AtomicU64::new(0);

fn global_exec_cache() -> &'static Mutex<ExecMemfdCache> {
    EXEC_CACHE.get_or_init(|| {
        let fd_cap = usize::try_from(appine_hal::fd_limit() / 8)
            .unwrap_or(EXEC_CACHE_MAX_ENTRIES)
            .clamp(16, EXEC_CACHE_MAX_ENTRIES);
        Mutex::new(ExecMemfdCache::new(fd_cap, EXEC_CACHE_MAX_BYTES))
    })
}

fn exec_cache_epoch() -> u64 {
    EXEC_CACHE_EPOCH.load(Ordering::Acquire)
}

pub(crate) fn bump_exec_cache_epoch() {
    EXEC_CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
}

pub(crate) fn clear_exec_cache() {
    bump_exec_cache_epoch();
    if let Some(cache) = EXEC_CACHE.get() {
        lock_unpoison(cache).clear();
    }
    if let Some(cache) = SVC_SCAN_CACHE.get() {
        lock_unpoison(cache).clear();
    }
}

const SVC_SCAN_CACHE_MAX_ENTRIES: usize = 1024;
/// Upper bound for scanning dynamically linked main executable `.text` segments for direct
/// `svc #0` instructions (such as Go's `go`/`compile`/`dockerd` PIE binaries in the 5–30 MiB
/// range, which cache cleanly in `ExecMemfdCache` up to `FAST_SVC_PIC_MAX_SEG_BYTES = 60 MiB`,
/// while still skipping huge C++/JS runtimes like `node` (~46 MiB) and Chromium (>100 MiB)).
const MAX_SVC_SCAN_SEG_BYTES: u64 = 32 * 1024 * 1024;
const INSN_SVC0: u32 = 0xd400_0001;
const ELF_EM_AARCH64: u16 = 183;
const ELF_MAX_SHNUM: u16 = 256;
const ELF_SHT_PROGBITS: u32 = 1;
const ELF_SHF_EXECINSTR: u64 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SvcScanKey {
    file: FileIdentity,
    file_off: u64,
    filesz: u64,
    epoch: u64,
}

struct SvcScanEntry {
    has_svc: bool,
    last_use: u64,
}

struct SvcScanCache {
    entries: HashMap<SvcScanKey, SvcScanEntry>,
    max_entries: usize,
    clock: u64,
    #[cfg(test)]
    hits: u64,
    #[cfg(test)]
    misses: u64,
}

impl SvcScanCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries,
            clock: 0,
            #[cfg(test)]
            hits: 0,
            #[cfg(test)]
            misses: 0,
        }
    }

    fn key_for_identity(file: FileIdentity, file_off: u64, filesz: u64, epoch: u64) -> SvcScanKey {
        SvcScanKey {
            file,
            file_off,
            filesz,
            epoch,
        }
    }

    fn key_for(
        host_fd: RawFd,
        file_off: u64,
        filesz: u64,
        epoch: u64,
    ) -> Result<SvcScanKey, Errno> {
        Ok(Self::key_for_identity(
            FileIdentity::from_fd(host_fd)?,
            file_off,
            filesz,
            epoch,
        ))
    }

    fn get_locked(&mut self, key: &SvcScanKey) -> Option<bool> {
        if let Some(entry) = self.entries.get_mut(key) {
            self.clock += 1;
            entry.last_use = self.clock;
            #[cfg(test)]
            {
                self.hits += 1;
            }
            return Some(entry.has_svc);
        }
        None
    }

    fn insert_locked(&mut self, key: SvcScanKey, has_svc: bool) {
        if let Some(existing) = self.entries.get_mut(&key) {
            self.clock += 1;
            existing.has_svc = has_svc;
            existing.last_use = self.clock;
            return;
        }
        #[cfg(test)]
        {
            self.misses += 1;
        }
        while !self.entries.is_empty() && self.entries.len() >= self.max_entries {
            if let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_use)
                .map(|(&k, _)| k)
            {
                self.entries.remove(&victim);
            } else {
                break;
            }
        }
        if self.max_entries > 0 {
            self.clock += 1;
            self.entries.insert(
                key,
                SvcScanEntry {
                    has_svc,
                    last_use: self.clock,
                },
            );
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    #[cfg(test)]
    fn stats(&self) -> (u64, u64, usize) {
        (self.hits, self.misses, self.entries.len())
    }
}

static SVC_SCAN_CACHE: OnceLock<Mutex<SvcScanCache>> = OnceLock::new();

fn global_svc_scan_cache() -> &'static Mutex<SvcScanCache> {
    SVC_SCAN_CACHE.get_or_init(|| Mutex::new(SvcScanCache::new(SVC_SCAN_CACHE_MAX_ENTRIES)))
}

/// Mirrors `is_skip_fast_svc_prev` in `guest.c`: returns true for `mov x8/w8, #imm`
/// immediately preceding a syscall that Fast-SVC intentionally leaves for `SIGSYS`.
#[inline]
fn is_skip_fast_svc_prev(insn: u32) -> bool {
    if (insn & 0x7fe0_001f) != 0x5280_0008 {
        return false;
    }
    let nr = (insn >> 5) & 0xffff;
    matches!(nr, 93 | 94 | 139 | 215 | 220 | 435)
}

fn pread_full_or_eof(fd: RawFd, off: u64, dst: &mut [u8]) -> Result<usize, Errno> {
    let mut done = 0usize;
    while done < dst.len() {
        let pos = off
            .checked_add(done as u64)
            .and_then(|o| libc::off_t::try_from(o).ok())
            .ok_or(Errno::EIO)?;
        let nr = unsafe { libc::pread(fd, dst[done..].as_mut_ptr().cast(), dst.len() - done, pos) };
        if nr < 0 {
            let err = last_errno(libc::EIO);
            if err == Errno::EINTR {
                continue;
            }
            return Err(err);
        }
        if nr == 0 {
            break;
        }
        done += nr as usize;
    }
    Ok(done)
}

/// Scans an ELF64 LE AArch64 executable segment's `SHT_PROGBITS | SHF_EXECINSTR` sections
/// (mirroring `guest.c::patch_elf_exec_segment_locked`) and reports whether any patchable
/// `svc #0` instruction exists in `[file_off, file_off + filesz)`.
fn elf_exec_seg_has_patchable_svc(
    host_fd: RawFd,
    seg_vaddr: u64,
    file_off: u64,
    filesz: u64,
) -> Result<bool, Errno> {
    if filesz < 4 || (seg_vaddr & 3) != 0 {
        return Ok(false);
    }
    let Some(seg_file_end) = file_off.checked_add(filesz) else {
        return Ok(false);
    };
    let ranges = read_aarch64_elf_exec_sections(host_fd, None, file_off, seg_file_end)?;
    let mut buf = [0u8; 64 * 1024];
    for (rel_lo, rel_hi) in ranges {
        let mut prev_word = if rel_lo >= 4 {
            let mut prev_bytes = [0u8; 4];
            if pread_full_or_eof(host_fd, file_off + rel_lo - 4, &mut prev_bytes)? == 4 {
                Some(u32::from_le_bytes(prev_bytes))
            } else {
                Some(0)
            }
        } else {
            None
        };

        let mut off = rel_lo;
        while off < rel_hi {
            let want = ((rel_hi - off) as usize).min(buf.len());
            let got = pread_full_or_eof(host_fd, file_off + off, &mut buf[..want])?;
            let aligned_got = got & !3;
            for chunk in buf[..aligned_got].chunks_exact(4) {
                let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if w == INSN_SVC0 && !prev_word.is_some_and(is_skip_fast_svc_prev) {
                    return Ok(true);
                }
                prev_word = Some(w);
            }
            if got < want {
                // Past EOF: guest.c zero-fills remaining bytes (never INSN_SVC0).
                break;
            }
            off += want as u64;
        }
    }
    Ok(false)
}

/// Cached `has_svc` probe for dynamically linked main executable segments (`<= MAX_SVC_SCAN_SEG_BYTES`).
/// On any I/O error or concurrent file/epoch change, fails safe to `true` (uncached) so the
/// helper falls back to its normal anonymous copy + scan path.
#[allow(clippy::too_many_arguments)]
fn exec_seg_has_patchable_svc_with_id_in(
    cache_lock: &Mutex<SvcScanCache>,
    epoch: &AtomicU64,
    expected_epoch: u64,
    host_fd: RawFd,
    cached_file: Option<FileIdentity>,
    seg_vaddr: u64,
    file_off: u64,
    filesz: u64,
) -> bool {
    let key = match cached_file {
        Some(file) => SvcScanCache::key_for_identity(file, file_off, filesz, expected_epoch),
        None => match SvcScanCache::key_for(host_fd, file_off, filesz, expected_epoch) {
            Ok(k) => k,
            Err(_) => return true,
        },
    };
    {
        let mut cache = lock_unpoison(cache_lock);
        if let Some(hit) = cache.get_locked(&key) {
            return hit;
        }
    }
    let Ok(has_svc) = elf_exec_seg_has_patchable_svc(host_fd, seg_vaddr, file_off, filesz) else {
        return true;
    };
    if epoch.load(Ordering::Acquire) != expected_epoch {
        return true;
    }
    let Ok(key_after) = SvcScanCache::key_for(host_fd, file_off, filesz, expected_epoch) else {
        return true;
    };
    if key_after != key {
        return true;
    }
    let mut cache = lock_unpoison(cache_lock);
    if epoch.load(Ordering::Acquire) != expected_epoch {
        return true;
    }
    cache.insert_locked(key, has_svc);
    has_svc
}

#[cfg(test)]
fn exec_seg_has_patchable_svc_in(
    cache_lock: &Mutex<SvcScanCache>,
    epoch: &AtomicU64,
    host_fd: RawFd,
    seg_vaddr: u64,
    file_off: u64,
    filesz: u64,
) -> bool {
    let expected_epoch = epoch.load(Ordering::Acquire);
    exec_seg_has_patchable_svc_with_id_in(
        cache_lock,
        epoch,
        expected_epoch,
        host_fd,
        None,
        seg_vaddr,
        file_off,
        filesz,
    )
}

fn exec_seg_has_patchable_svc_with_id(
    host_fd: RawFd,
    file: FileIdentity,
    expected_epoch: u64,
    seg_vaddr: u64,
    file_off: u64,
    filesz: u64,
) -> bool {
    exec_seg_has_patchable_svc_with_id_in(
        global_svc_scan_cache(),
        &EXEC_CACHE_EPOCH,
        expected_epoch,
        host_fd,
        Some(file),
        seg_vaddr,
        file_off,
        filesz,
    )
}

fn exec_memfd_try_get_in(
    cache_lock: &Mutex<ExecMemfdCache>,
    host_fd: RawFd,
    seg_off: u64,
    seg_len: u64,
) -> Option<ExecMemfd> {
    let (key, _) = ExecMemfdCache::key_for(host_fd, seg_off, seg_len).ok()?;
    let mut cache = lock_unpoison(cache_lock);
    cache.get_locked(&key)
}

fn exec_memfd_try_get(host_fd: RawFd, seg_off: u64, seg_len: u64) -> Option<ExecMemfd> {
    exec_memfd_try_get_in(global_exec_cache(), host_fd, seg_off, seg_len)
}

fn exec_memfd_try_get_patched_in(
    cache_lock: &Mutex<ExecMemfdCache>,
    host_fd: RawFd,
    seg_off: u64,
    seg_len: u64,
    scan_off: u64,
    scan_len: u64,
) -> Option<ExecMemfd> {
    let (key, _) =
        ExecMemfdCache::key_for_patched(host_fd, seg_off, seg_len, scan_off, scan_len).ok()?;
    let mut cache = lock_unpoison(cache_lock);
    cache.get_locked(&key)
}

fn exec_memfd_try_get_patched(
    host_fd: RawFd,
    seg_off: u64,
    seg_len: u64,
    scan_off: u64,
    scan_len: u64,
) -> Option<ExecMemfd> {
    exec_memfd_try_get_patched_in(
        global_exec_cache(),
        host_fd,
        seg_off,
        seg_len,
        scan_off,
        scan_len,
    )
}

/// Populates or fetches a sealed executable `memfd` strictly outside the kernel BKL.
/// Uses `initial_key` for the fast-path lookup (avoiding duplicate `fstat`s when callers already
/// stat'd the FD) and invokes `recheck_key_fn` after `build_fn` on cache misses to detect torn
/// reads or concurrent modifications.
fn exec_memfd_populate_in<K, B>(
    cache_lock: &Mutex<ExecMemfdCache>,
    epoch: &AtomicU64,
    expected_epoch: u64,
    initial_key: Result<(ExecCacheKey, u64), Errno>,
    recheck_key_fn: K,
    build_fn: B,
) -> Result<ExecMemfd, Errno>
where
    K: FnOnce() -> Result<(ExecCacheKey, u64), Errno>,
    B: FnOnce(&ExecCacheKey, u64) -> Result<ExecMemfd, Errno>,
{
    if epoch.load(Ordering::Acquire) != expected_epoch {
        return Err(Errno::EAGAIN);
    }
    let (key, copy_len) = initial_key?;
    {
        let mut cache = lock_unpoison(cache_lock);
        if let Some(hit) = cache.get_locked(&key) {
            return Ok(hit);
        }
    }
    // Build and seal the memfd outside the cache lock so concurrent threads do not stall.
    let item = build_fn(&key, copy_len)?;
    // Re-check epoch and re-stat after pread so a concurrent modification (even within the same
    // coarse filesystem timestamp tick) never caches or maps torn bytes.
    if epoch.load(Ordering::Acquire) != expected_epoch {
        return Err(Errno::EAGAIN);
    }
    let (key_after, copy_len_after) = recheck_key_fn()?;
    if key_after != key || copy_len_after != copy_len {
        return Err(Errno::EAGAIN);
    }
    let mut cache = lock_unpoison(cache_lock);
    if epoch.load(Ordering::Acquire) != expected_epoch {
        return Err(Errno::EAGAIN);
    }
    let total = key.seg_len.saturating_add(item.island_len);
    Ok(cache.insert_locked(key, item, total))
}

#[allow(clippy::too_many_arguments)]
fn exec_memfd_get_or_create_with_id_in(
    cache_lock: &Mutex<ExecMemfdCache>,
    epoch: &AtomicU64,
    host_fd: RawFd,
    cached_file: Option<FileIdentity>,
    seg_off: u64,
    seg_len: u64,
    expected_epoch: u64,
) -> Result<ExecMemfd, Errno> {
    let page = host_page_size();
    let initial_key = match cached_file {
        Some(file) => ExecMemfdCache::key_for_identity_with_page_size(file, seg_off, seg_len, page),
        None => ExecMemfdCache::key_for_with_page_size(host_fd, seg_off, seg_len, page),
    };
    exec_memfd_populate_in(
        cache_lock,
        epoch,
        expected_epoch,
        initial_key,
        || ExecMemfdCache::key_for_with_page_size(host_fd, seg_off, seg_len, page),
        |key, copy_len| {
            Ok(ExecMemfd {
                fd: Arc::new(build_sealed_exec_memfd(
                    host_fd,
                    seg_off,
                    copy_len,
                    key.seg_len,
                )?),
                island_len: 0,
            })
        },
    )
}

fn exec_memfd_get_or_create_in(
    cache_lock: &Mutex<ExecMemfdCache>,
    epoch: &AtomicU64,
    host_fd: RawFd,
    seg_off: u64,
    seg_len: u64,
    expected_epoch: u64,
) -> Result<ExecMemfd, Errno> {
    exec_memfd_get_or_create_with_id_in(
        cache_lock,
        epoch,
        host_fd,
        None,
        seg_off,
        seg_len,
        expected_epoch,
    )
}

fn exec_memfd_get_or_create(
    host_fd: RawFd,
    seg_off: u64,
    seg_len: u64,
    expected_epoch: u64,
) -> Result<ExecMemfd, Errno> {
    exec_memfd_get_or_create_in(
        global_exec_cache(),
        &EXEC_CACHE_EPOCH,
        host_fd,
        seg_off,
        seg_len,
        expected_epoch,
    )
}

fn exec_memfd_get_or_create_with_id(
    host_fd: RawFd,
    file: FileIdentity,
    seg_off: u64,
    seg_len: u64,
    expected_epoch: u64,
) -> Result<ExecMemfd, Errno> {
    exec_memfd_get_or_create_with_id_in(
        global_exec_cache(),
        &EXEC_CACHE_EPOCH,
        host_fd,
        Some(file),
        seg_off,
        seg_len,
        expected_epoch,
    )
}

/// Populates or fetches a pre-patched sealed executable `memfd` (with appended PIC Fast-SVC
/// island) strictly outside the kernel BKL, guarded by `EXEC_CACHE_EPOCH` and post-read `fstat`.
#[allow(clippy::too_many_arguments)]
fn exec_memfd_get_or_create_patched_with_id_in(
    cache_lock: &Mutex<ExecMemfdCache>,
    epoch: &AtomicU64,
    host_fd: RawFd,
    cached_file: Option<FileIdentity>,
    seg_off: u64,
    seg_len: u64,
    scan_off: u64,
    scan_len: u64,
    expected_epoch: u64,
) -> Result<ExecMemfd, Errno> {
    let page = host_page_size();
    let initial_key = match cached_file {
        Some(file) => ExecMemfdCache::key_for_patched_identity_with_page_size(
            file, seg_off, seg_len, scan_off, scan_len, page,
        ),
        None => ExecMemfdCache::key_for_patched_with_page_size(
            host_fd, seg_off, seg_len, scan_off, scan_len, page,
        ),
    };
    exec_memfd_populate_in(
        cache_lock,
        epoch,
        expected_epoch,
        initial_key,
        || {
            ExecMemfdCache::key_for_patched_with_page_size(
                host_fd, seg_off, seg_len, scan_off, scan_len, page,
            )
        },
        |key, copy_len| {
            let ExecCacheMode::Patched {
                scan_off: eff_scan_off,
                scan_len: eff_scan_len,
            } = key.mode
            else {
                unreachable!();
            };
            build_sealed_patched_exec_memfd(
                host_fd,
                seg_off,
                copy_len,
                key.seg_len,
                eff_scan_off,
                eff_scan_len,
                page,
            )
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn exec_memfd_get_or_create_patched_in(
    cache_lock: &Mutex<ExecMemfdCache>,
    epoch: &AtomicU64,
    host_fd: RawFd,
    seg_off: u64,
    seg_len: u64,
    scan_off: u64,
    scan_len: u64,
    expected_epoch: u64,
) -> Result<ExecMemfd, Errno> {
    exec_memfd_get_or_create_patched_with_id_in(
        cache_lock,
        epoch,
        host_fd,
        None,
        seg_off,
        seg_len,
        scan_off,
        scan_len,
        expected_epoch,
    )
}

fn exec_memfd_get_or_create_patched(
    host_fd: RawFd,
    seg_off: u64,
    seg_len: u64,
    scan_off: u64,
    scan_len: u64,
    expected_epoch: u64,
) -> Result<ExecMemfd, Errno> {
    exec_memfd_get_or_create_patched_in(
        global_exec_cache(),
        &EXEC_CACHE_EPOCH,
        host_fd,
        seg_off,
        seg_len,
        scan_off,
        scan_len,
        expected_epoch,
    )
}

#[allow(clippy::too_many_arguments)]
fn exec_memfd_get_or_create_patched_with_id(
    host_fd: RawFd,
    file: FileIdentity,
    seg_off: u64,
    seg_len: u64,
    scan_off: u64,
    scan_len: u64,
    expected_epoch: u64,
) -> Result<ExecMemfd, Errno> {
    exec_memfd_get_or_create_patched_with_id_in(
        global_exec_cache(),
        &EXEC_CACHE_EPOCH,
        host_fd,
        Some(file),
        seg_off,
        seg_len,
        scan_off,
        scan_len,
        expected_epoch,
    )
}

pub(crate) fn memfd_exec_blocked() -> bool {
    MEMFD_EXEC_BLOCKED.load(Ordering::Acquire)
}

fn latch_host_memfd_exec_blocked() {
    if !MEMFD_EXEC_BLOCKED.swap(true, Ordering::AcqRel) {
        clear_exec_cache();
    }
}

fn sync_memfd_exec_blocked(proc: &NativeProc) {
    if proc.shm.hdr().memfd_exec_blocked.load(Ordering::Acquire) != 0 {
        latch_host_memfd_exec_blocked();
    }
}

/// How `/proc/<pid>/maps` labels and pinned GPU/audio mappings are acknowledged on `ACT_MAP_FD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MapAckMode {
    /// No label or pinned resource needs tracking (0 extra RPC).
    None,
    /// Non-pinned labeled mapping: helper writes VA into `NativeSlot` and resumes with 0 extra
    /// RPC; host drains it into `Mm::native_maps` on the next BKL entry or `/proc/<pid>/maps`.
    DeferredPiggyback,
    /// Pinned GPU/audio mapping, `MAP_FIXED` overlapping a pinned mapping, or writable
    /// `MAP_SHARED` overlay hold: synchronous `RPC_MAP_DONE` so `Arc<dyn Mapping>` and
    /// `OvlWritableMapHold` bind/release in exact lockstep with the helper.
    SyncRpc,
}

fn map_fd_ack_mode(
    has_pinned: bool,
    fixed_overlaps_pinned: bool,
    has_ovl_hold: bool,
    has_label: bool,
) -> MapAckMode {
    if has_pinned || fixed_overlaps_pinned || has_ovl_hold {
        MapAckMode::SyncRpc
    } else if has_label {
        MapAckMode::DeferredPiggyback
    } else {
        MapAckMode::None
    }
}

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

fn trim_c_ascii(val: &[u8]) -> &[u8] {
    val.strip_suffix(b"\0").unwrap_or(val).trim_ascii()
}

fn parse_mode(val: &[u8]) -> Option<NativeMode> {
    let val = trim_c_ascii(val);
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

fn path_basename(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

/// Binary translators (Valgrind tools, QEMU user-mode) inspect `/proc/self/maps` strictly and
/// decode raw instructions from client ELF mappings (`ld-linux`, `libc.so`) in their own JIT.
/// Rewriting `svc #0` into branches to helper-created Fast-SVC islands (`b <island> -> br x17`
/// above 256 GiB) breaks their decoders and address-space trackers; keep them native on Tier 3
/// using pure `seccomp-bpf` `SIGSYS` instead.
fn is_binary_translator_exe(exe_path: &[u8]) -> bool {
    if exe_path
        .windows(b"/valgrind/".len())
        .any(|w| w == b"/valgrind/")
    {
        return true;
    }
    let base = path_basename(exe_path);
    const TRANSLATOR_PREFIXES: &[&[u8]] = &[
        b"memcheck-",
        b"helgrind-",
        b"drd-",
        b"massif-",
        b"callgrind-",
        b"cachegrind-",
        b"dhat-",
        b"lackey-",
        b"none-",
        b"exp-bbv-",
        b"exp-sgcheck-",
        b"qemu-aarch64",
    ];
    base == b"valgrind" || TRANSLATOR_PREFIXES.iter().any(|p| base.starts_with(p))
}

#[cfg(test)]
fn fast_svc_enabled_with_host(envp: &[Vec<u8>], exe_path: &[u8], host_val: Option<&[u8]>) -> bool {
    !is_binary_translator_exe(exe_path)
        && resolve_env_with_host(
            envp,
            b"APPINE_NATIVE_FAST_SVC=",
            host_val,
            parse_toggle,
            true,
        )
}

/// Whether Phase 2 Fast-SVC load-time ELF `.text` rewriting is enabled (default `true`; set
/// `APPINE_NATIVE_FAST_SVC=0` to force `SIGSYS`-only mode for A/B benchmarking or debugging).
/// Disabled automatically for guest binary translators such as Valgrind tools and QEMU user-mode.
pub(crate) fn fast_svc_enabled(envp: &[Vec<u8>], exe_path: &[u8]) -> bool {
    !is_binary_translator_exe(exe_path)
        && resolve_env(
            envp,
            "APPINE_NATIVE_FAST_SVC",
            b"APPINE_NATIVE_FAST_SVC=",
            parse_toggle,
            true,
        )
}

#[cfg(test)]
fn zygote_enabled_with_host(envp: &[Vec<u8>], host_val: Option<&[u8]>) -> bool {
    resolve_env_with_host(envp, b"APPINE_NATIVE_ZYGOTE=", host_val, parse_toggle, true)
}

/// Whether the pre-forked single-threaded `--zygote` helper spawner is enabled (default `true`;
/// set `APPINE_NATIVE_ZYGOTE=0` to force direct `fork+execve` per native process).
fn zygote_enabled(envp: &[Vec<u8>]) -> bool {
    resolve_env(
        envp,
        "APPINE_NATIVE_ZYGOTE",
        b"APPINE_NATIVE_ZYGOTE=",
        parse_toggle,
        true,
    )
}

#[cfg(test)]
fn zygote_spare_enabled_with_host(envp: &[Vec<u8>], host_val: Option<&[u8]>) -> bool {
    resolve_env_with_host(
        envp,
        b"APPINE_NATIVE_ZYGOTE_SPARE=",
        host_val,
        parse_toggle,
        true,
    )
}

/// Whether `--zygote` may maintain a 1-slot background warm-spare child on non-constrained hosts
/// (default `true`; set `APPINE_NATIVE_ZYGOTE_SPARE=0` to disable for A/B benchmarking/debugging).
fn zygote_spare_enabled(envp: &[Vec<u8>]) -> bool {
    resolve_env(
        envp,
        "APPINE_NATIVE_ZYGOTE_SPARE",
        b"APPINE_NATIVE_ZYGOTE_SPARE=",
        parse_toggle,
        true,
    )
}

/// Strict gating for `--zygote`'s 1-slot background warm spare: requires an unconstrained host
/// (`!android_phantom_restricted()`) AND an unconstrained helper cap (`cap == 0 || cap > 32`) so
/// stock Android's 32-process phantom ceiling is never tightened by an idle spare process.
const fn allow_zygote_warm_spare_for(
    android_restricted: bool,
    cap: usize,
    spare_toggle: bool,
) -> bool {
    spare_toggle && !android_restricted && !is_constrained_proc_cap(cap)
}

fn allow_zygote_warm_spare(cap: usize, envp: &[Vec<u8>]) -> bool {
    allow_zygote_warm_spare_for(
        android_phantom_restricted(),
        cap,
        zygote_spare_enabled(envp),
    )
}

/// Maximum steady-state `APPINE_NATIVE_MAX_PROCS` cap treated as a constrained helper pool
/// (matches Android's stock `max_phantom_processes = 32` budget where `ANDROID_PHANTOM_MAX_NATIVE_PROCS = 16`).
/// When `cap == 0` (unlimited) or `cap > CONSTRAINED_POOL_MAX_PROCS` (e.g. non-Android Linux,
/// Android < 12, or Android 12+ with Phantom Process Killer disabled), [`CONSTRAINED_ONLY_DBT_EXACT`]
/// services are admitted to Tier 3 natively instead of being held back in DBT.
const CONSTRAINED_POOL_MAX_PROCS: usize = 32;

const fn is_constrained_proc_cap(cap: usize) -> bool {
    cap != 0 && cap <= CONSTRAINED_POOL_MAX_PROCS
}

/// Classification of an executable under `APPINE_NATIVE_EXEC=auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutoExecClass {
    /// Always stay in Tier 1 DBT: short-lived shells, coreutils, exec-chain wrappers, and idle
    /// system/desktop/container plumbing daemons whose helper spawn or ~1.3 MiB per-process SHM
    /// footprint outweighs native execution.
    AlwaysDbt,
    /// Stay in Tier 1 DBT only when the native helper pool is constrained (`cap != 0 && cap <= 32`);
    /// otherwise run natively for CPU-intensive or latency-sensitive work (audio DSP, container
    /// image pulls/unpacking, SSH/SFTP encryption).
    ConstrainedOnlyDbt,
    /// Eligible for Tier 3 native execution whenever a helper slot is available.
    Native,
}

impl AutoExecClass {
    const fn permits_native(self, cap: usize) -> bool {
        match self {
            Self::AlwaysDbt => false,
            Self::ConstrainedOnlyDbt => !is_constrained_proc_cap(cap),
            Self::Native => true,
        }
    }
}

/// Strictly byte-sorted basenames always kept in Tier 1 DBT under `APPINE_NATIVE_EXEC=auto`.
const ALWAYS_DBT_EXACT: &[&[u8]] = &[
    b"DiscoverNotifier",
    b"[",
    b"aardvark-dns",
    b"accounts-daemon",
    b"agetty",
    b"ash",
    b"avahi-daemon",
    b"awk",
    b"baloo_file",
    b"baloo_file_extractor",
    b"basename",
    b"bash",
    b"busybox",
    b"bwrap",
    b"cat",
    b"catatonit",
    b"chgrp",
    b"chmod",
    b"chown",
    b"chroot",
    b"chrt",
    b"clear",
    b"cmp",
    b"colord",
    b"comm",
    b"conmon",
    b"coreutils",
    b"cp",
    b"cron",
    b"crond",
    b"crun",
    b"csh",
    b"cut",
    b"dash",
    b"date",
    b"dbus-broker",
    b"dbus-broker-launch",
    b"dbus-daemon",
    b"dbus-launch",
    b"dbus-run-session",
    b"dbus-send",
    b"dbus-update-activation-environment",
    b"dconf-service",
    b"dd",
    b"df",
    b"diff",
    b"dir",
    b"dirmngr",
    b"dirname",
    b"doas",
    b"docker",
    b"docker-init",
    b"docker-proxy",
    b"du",
    b"dumb-init",
    b"dunst",
    b"echo",
    b"egrep",
    b"env",
    b"evolution-addressbook-factory",
    b"evolution-alarm-notify",
    b"evolution-calendar-factory",
    b"evolution-source-registry",
    b"expr",
    b"false",
    b"fgrep",
    b"find",
    b"fish",
    b"flatpak-portal",
    b"flatpak-session-helper",
    b"flock",
    b"fmt",
    b"fold",
    b"free",
    b"fuse-overlayfs",
    b"fusermount",
    b"fusermount3",
    b"gawk",
    b"gcr-ssh-agent",
    b"geoclue",
    b"getconf",
    b"getent",
    b"getopt",
    b"getty",
    b"gmenudbusmenuproxy",
    b"gnome-keyring-daemon",
    b"gosu",
    b"gpg-agent",
    b"grep",
    b"groups",
    b"gvfsd",
    b"head",
    b"hexdump",
    b"hostname",
    b"hypridle",
    b"hyprpaper",
    b"id",
    b"init",
    b"install",
    b"ionice",
    b"ip",
    b"ip6tables",
    b"iptables",
    b"join",
    b"journalctl",
    b"kaccess",
    b"kactivitymanagerd",
    b"kbuildsycoca5",
    b"kbuildsycoca6",
    b"kclockd",
    b"kconf_update",
    b"kdeconnectd",
    b"kded5",
    b"kded6",
    b"keyboxd",
    b"kglobalacceld",
    b"kill",
    b"killall",
    b"kiod5",
    b"kiod6",
    b"kioworker",
    b"klogd",
    b"kscreen_backend_launcher",
    b"ksecretd",
    b"ksh",
    b"ksmserver",
    b"ksystemstats",
    b"kwallet-pam",
    b"kwalletd5",
    b"kwalletd6",
    b"kwin_wayland_wrapper",
    b"ln",
    b"locale",
    b"logger",
    b"login",
    b"loginctl",
    b"ls",
    b"lxqt-notificationd",
    b"lxqt-policykit-agent",
    b"lxqt-session",
    b"mako",
    b"mawk",
    b"mkdir",
    b"mkfifo",
    b"mknod",
    b"mksh",
    b"mktemp",
    b"mount",
    b"mountpoint",
    b"mv",
    b"netavark",
    b"newgidmap",
    b"newuidmap",
    b"nft",
    b"nice",
    b"nl",
    b"nohup",
    b"nproc",
    b"nsenter",
    b"od",
    b"openrc",
    b"org_kde_powerdevil",
    b"passt",
    b"pasta",
    b"paste",
    b"pgrep",
    b"pidof",
    b"pipewire-media-session",
    b"pkg-config",
    b"pkgconf",
    b"pkill",
    b"plasma-browser-integration-host",
    b"plasma_session",
    b"polkit-kde-authentication-agent-1",
    b"polkitd",
    b"power-profiles-daemon",
    b"printenv",
    b"printf",
    b"ps",
    b"pwd",
    b"rc-service",
    b"rc-status",
    b"readlink",
    b"realpath",
    b"reset",
    b"rm",
    b"rmdir",
    b"rootlesskit",
    b"rtkit-daemon",
    b"run-parts",
    b"runc",
    b"runsv",
    b"runsvdir",
    b"runuser",
    b"s6-supervise",
    b"s6-svscan",
    b"scdaemon",
    b"sed",
    b"seq",
    b"setpriv",
    b"setsid",
    b"sh",
    b"sleep",
    b"slirp4netns",
    b"sort",
    b"ss",
    b"ssh-agent",
    b"start-stop-daemon",
    b"startplasma-wayland",
    b"stat",
    b"stdbuf",
    b"stty",
    b"su",
    b"su-exec",
    b"sudo",
    b"supervise-daemon",
    b"swaybg",
    b"swayidle",
    b"sync",
    b"sysctl",
    b"syslogd",
    b"systemctl",
    b"systemd",
    b"tail",
    b"taskset",
    b"tcsh",
    b"tee",
    b"test",
    b"timeout",
    b"tini",
    b"touch",
    b"toybox",
    b"tput",
    b"tr",
    b"true",
    b"truncate",
    b"tty",
    b"udevd",
    b"udhcpc",
    b"udisksd",
    b"umount",
    b"uname",
    b"uniq",
    b"unlink",
    b"unshare",
    b"upowerd",
    b"uptime",
    b"vdir",
    b"watch",
    b"wc",
    b"whereis",
    b"which",
    b"whoami",
    b"wireplumber",
    b"wl-copy",
    b"wl-paste",
    b"xargs",
    b"xclip",
    b"xdg-dbus-proxy",
    b"xdg-desktop-portal",
    b"xdg-document-portal",
    b"xdg-permission-store",
    b"xembedsniproxy",
    b"xfce4-notifyd",
    b"xfce4-session",
    b"xfconfd",
    b"xfsettingsd",
    b"xsel",
    b"xtables-legacy-multi",
    b"xtables-nft-multi",
    b"xxd",
    b"yes",
    b"zsh",
];

/// Strictly byte-sorted basename prefixes always kept in Tier 1 DBT under `APPINE_NATIVE_EXEC=auto`.
const ALWAYS_DBT_PREFIXES: &[&[u8]] = &[
    b"at-spi",
    b"containerd-shim",
    b"gsd-",
    b"gvfsd-",
    b"ibus-",
    b"openrc-",
    b"systemd-",
    b"tracker-miner-",
    b"xdg-desktop-portal-",
];

/// Strictly byte-sorted basenames kept in Tier 1 DBT only under a constrained native helper pool
/// (such as stock Android 12+ with `max_phantom_processes = 32`); released to Tier 3 when the cap
/// is unrestricted (`0` or `> CONSTRAINED_POOL_MAX_PROCS`).
const CONSTRAINED_ONLY_DBT_EXACT: &[&[u8]] = &[
    b"containerd",
    b"dockerd",
    b"pipewire",
    b"pipewire-pulse",
    b"podman",
    b"pulseaudio",
    b"sftp-server",
    b"sshd",
];

/// Classifies `exe_path` for `APPINE_NATIVE_EXEC=auto` routing using a two-tier filter:
/// - [`AutoExecClass::AlwaysDbt`]: short-lived shells/coreutils, exec-chain wrappers, and idle
///   background plumbing daemons.
/// - [`AutoExecClass::ConstrainedOnlyDbt`]: CPU- or latency-sensitive daemons (`pipewire`,
///   `pulseaudio`, `dockerd`, `containerd`, `podman`, `sshd`, `sftp-server`) held in DBT only when
///   the native helper pool is constrained (`cap != 0 && cap <= CONSTRAINED_POOL_MAX_PROCS`).
/// - [`AutoExecClass::Native`]: compilers, language runtimes, benchmarks, and GUI/Wayland apps.
fn classify_auto_exec(exe_path: &[u8]) -> AutoExecClass {
    let base = path_basename(exe_path);
    if base.is_empty() {
        return AutoExecClass::AlwaysDbt;
    }
    if ALWAYS_DBT_EXACT.binary_search(&base).is_ok() {
        return AutoExecClass::AlwaysDbt;
    }
    if base == b"agent"
        && exe_path
            .windows(b"/geoclue-".len())
            .any(|w| w == b"/geoclue-")
    {
        return AutoExecClass::AlwaysDbt;
    }
    if ALWAYS_DBT_PREFIXES.iter().any(|p| base.starts_with(p)) {
        return AutoExecClass::AlwaysDbt;
    }
    if CONSTRAINED_ONLY_DBT_EXACT.binary_search(&base).is_ok() {
        return AutoExecClass::ConstrainedOnlyDbt;
    }
    AutoExecClass::Native
}

/// Returns true only for libc and dynamic-linker shared objects where syscall wrappers live.
/// Other shared libraries skip load-time `.text` `svc #0` scanning; `seccomp-bpf` stays 100%
/// armed as fallback for any rare inline `svc #0`.
pub(crate) fn should_scan_fast_svc_lib(path: Option<&[u8]>) -> bool {
    let Some(path) = path else {
        return false;
    };
    let base = path_basename(path);
    base.starts_with(b"libc.so")
        || (base.starts_with(b"libc-") && base.ends_with(b".so"))
        || base.starts_with(b"ld-linux")
        || base.starts_with(b"ld-musl")
        || base.starts_with(b"libpthread.so")
}

fn parse_max_procs(val: &[u8]) -> Option<usize> {
    std::str::from_utf8(trim_c_ascii(val))
        .ok()?
        .parse::<usize>()
        .ok()
}

fn parse_explicit_max_procs(val: &[u8]) -> Option<Option<usize>> {
    parse_max_procs(val).map(Some)
}

/// Determines whether Android's Phantom Process Killer is disabled from:
/// - `sdk_level`: parsed `ro.build.version.sdk` (`1..31` predates Phantom Process Killer),
/// - `sys_override`: `sys.fflag.override.settings_enable_monitor_phantom_procs`,
/// - `persist_override`: `persist.sys.fflag.override.settings_enable_monitor_phantom_procs`.
///
/// Mirrors AOSP `FeatureFlagUtils.isEnabled` property precedence (`sys.fflag.override.*` before
/// `persist.sys.fflag.override.*`) and fails closed (missing, empty, or unrecognized values are
/// treated as restricted) so stock Android 12+ stays below `max_phantom_processes = 32`.
#[cfg(any(target_os = "android", test))]
fn android_phantom_killer_disabled_from(
    sdk_level: Option<u32>,
    sys_override: Option<&[u8]>,
    persist_override: Option<&[u8]>,
) -> bool {
    if sdk_level.is_some_and(|sdk| sdk > 0 && sdk < ANDROID_PHANTOM_KILLER_MIN_SDK) {
        return true;
    }
    let effective = sys_override
        .map(trim_c_ascii)
        .filter(|v| !v.is_empty())
        .or_else(|| persist_override.map(trim_c_ascii).filter(|v| !v.is_empty()));
    matches!(effective, Some(v) if v.eq_ignore_ascii_case(b"false"))
}

#[cfg(target_os = "android")]
fn read_android_sysprop(name: &CStr) -> Option<([u8; libc::PROP_VALUE_MAX as usize], usize)> {
    let mut buf = [0u8; libc::PROP_VALUE_MAX as usize];
    // SAFETY: `name` is NUL-terminated and `buf` has `PROP_VALUE_MAX` bytes as required by Bionic.
    let len = unsafe { libc::__system_property_get(name.as_ptr(), buf.as_mut_ptr().cast()) };
    (len > 0).then(|| (buf, (len as usize).min(buf.len())))
}

#[cfg(target_os = "android")]
fn android_sdk_level() -> Option<u32> {
    static SDK: OnceLock<Option<u32>> = OnceLock::new();
    *SDK.get_or_init(|| {
        let (buf, len) = read_android_sysprop(c"ro.build.version.sdk")?;
        std::str::from_utf8(trim_c_ascii(&buf[..len]))
            .ok()?
            .parse::<u32>()
            .ok()
            .filter(|&v| v > 0)
    })
}

fn android_phantom_restricted() -> bool {
    #[cfg(target_os = "android")]
    {
        let sdk = android_sdk_level();
        if sdk.is_some_and(|level| level < ANDROID_PHANTOM_KILLER_MIN_SDK) {
            return false;
        }
        let sys = read_android_sysprop(c"sys.fflag.override.settings_enable_monitor_phantom_procs");
        let persist = read_android_sysprop(
            c"persist.sys.fflag.override.settings_enable_monitor_phantom_procs",
        );
        !android_phantom_killer_disabled_from(
            sdk,
            sys.as_ref().map(|(b, l)| &b[..*l]),
            persist.as_ref().map(|(b, l)| &b[..*l]),
        )
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

const fn default_max_native_procs_for(android_restricted: bool) -> usize {
    if android_restricted {
        ANDROID_PHANTOM_MAX_NATIVE_PROCS
    } else {
        UNRESTRICTED_MAX_NATIVE_PROCS
    }
}

fn default_max_native_procs() -> usize {
    default_max_native_procs_for(android_phantom_restricted())
}

#[cfg(test)]
fn max_native_procs_with_host(envp: &[Vec<u8>], host_val: Option<&[u8]>) -> usize {
    resolve_env_with_host(
        envp,
        b"APPINE_NATIVE_MAX_PROCS=",
        host_val,
        parse_explicit_max_procs,
        None,
    )
    .unwrap_or_else(default_max_native_procs)
}

fn explicit_max_native_procs(envp: &[Vec<u8>]) -> Option<usize> {
    resolve_env(
        envp,
        "APPINE_NATIVE_MAX_PROCS",
        b"APPINE_NATIVE_MAX_PROCS=",
        parse_explicit_max_procs,
        None,
    )
}

/// Race-free reservation of one active native helper slot against `APPINE_NATIVE_MAX_PROCS`.
/// Dropping without calling `commit()` automatically releases the slot.
pub(crate) struct ProcReservation {
    /// Explicit `APPINE_NATIVE_MAX_PROCS` override if set; `None` tracks
    /// [`default_max_native_procs`] dynamically across subsequent `fork()` calls.
    explicit_cap: Option<usize>,
    committed: bool,
}

/// Hard ceiling on transient `fork()` burst slots on stock Android 12+ when `cap <= 26`, keeping
/// total child OS processes (helpers + `--zygote` + `logcat`) safely below stock Android's
/// `max_phantom_processes = 32`.
const ANDROID_FORK_BURST_CEILING: usize = 26;

/// Returns the transient `ACTIVE_PROCS` limit used by `execute_fork` so an already-native process
/// can still `fork()` (e.g. `fork+execve` where the child drops back to DBT at `execve`) even when
/// `ACTIVE_PROCS` has reached the steady-state `execve` admission cap `cap`.
fn fork_burst_cap_with_ceiling(cap: usize, android_restricted: bool) -> usize {
    if cap == 0 {
        return 0;
    }
    let burst = cap.saturating_add(cap.clamp(4, 10));
    if android_restricted && cap <= ANDROID_FORK_BURST_CEILING {
        return burst.min(ANDROID_FORK_BURST_CEILING);
    }
    burst
}

#[cfg(test)]
fn fork_burst_cap(cap: usize) -> usize {
    fork_burst_cap_with_ceiling(cap, android_phantom_restricted())
}

impl ProcReservation {
    #[cfg(test)]
    fn try_acquire(explicit_cap: Option<usize>) -> Option<Self> {
        let limit = explicit_cap.unwrap_or_else(default_max_native_procs);
        Self::try_acquire_with_limit(explicit_cap, limit)
    }

    /// Acquires a helper slot for `execute_fork` (runs strictly off-BKL): allows transient burst
    /// headroom above `cap` via [`fork_burst_cap_with_ceiling`] and waits briefly if burst slots
    /// are momentarily saturated by concurrent `fork+execve` children transitioning back to DBT.
    fn try_acquire_for_fork(explicit_cap: Option<usize>) -> Option<Self> {
        let restricted = android_phantom_restricted();
        let cap = explicit_cap.unwrap_or_else(|| default_max_native_procs_for(restricted));
        let limit = fork_burst_cap_with_ceiling(cap, restricted);
        if let Some(r) = Self::try_acquire_with_limit(explicit_cap, limit) {
            return Some(r);
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        while std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(2));
            if let Some(r) = Self::try_acquire_with_limit(explicit_cap, limit) {
                return Some(r);
            }
        }
        None
    }

    fn try_acquire_with_limit(explicit_cap: Option<usize>, limit: usize) -> Option<Self> {
        if limit == 0 {
            ACTIVE_PROCS.fetch_add(1, Ordering::AcqRel);
            return Some(Self {
                explicit_cap,
                committed: false,
            });
        }
        let mut cur = ACTIVE_PROCS.load(Ordering::Acquire);
        loop {
            if cur >= limit {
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
                        explicit_cap,
                        committed: false,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn explicit_cap(&self) -> Option<usize> {
        self.explicit_cap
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
    let helper = helper?;
    let auto_class = match mode_for_envp(envp) {
        NativeMode::Disabled => return None,
        NativeMode::Always => AutoExecClass::Native,
        NativeMode::Auto => {
            let class = classify_auto_exec(exe_path);
            if class == AutoExecClass::AlwaysDbt {
                return None;
            }
            class
        }
    };
    if let Some(task) = task
        && (crate::ptrace::traced(task) || task.seccomp_on.load(Ordering::Relaxed))
    {
        return None;
    }
    let explicit_cap = explicit_max_native_procs(envp);
    let cap = explicit_cap.unwrap_or_else(default_max_native_procs);
    if !auto_class.permits_native(cap) {
        return None;
    }
    let Some(reservation) = ProcReservation::try_acquire_with_limit(explicit_cap, cap) else {
        crate::debug::log(format_args!(
            "native_exec: active cap ({cap}) reached; falling back to DBT"
        ));
        return None;
    };
    Some((reservation, helper.clone()))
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

/// Reads the longest readable leading prefix of `[addr, addr + dst.len())` from the native helper.
pub(crate) fn vm_read_partial(host_pid: i32, addr: u64, dst: &mut [u8]) -> usize {
    if dst.is_empty() || addr >= GUEST_VA_LIMIT {
        return 0;
    }
    let max_len = ((GUEST_VA_LIMIT - addr) as usize).min(dst.len());
    let mut done = 0usize;
    while done < max_len {
        let Some(cur) = addr.checked_add(done as u64) else {
            break;
        };
        let local = libc::iovec {
            iov_base: dst[done..max_len].as_mut_ptr().cast(),
            iov_len: max_len - done,
        };
        let remote = libc::iovec {
            iov_base: cur as *mut libc::c_void,
            iov_len: max_len - done,
        };
        let n = unsafe { libc::process_vm_readv(host_pid, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            break;
        }
        done += n as usize;
    }
    done
}

/// Returns `(total_ns, sys_ns)` CPU time consumed by native helper thread `(host_pid, host_tid)`.
/// Uses the host per-thread POSIX CPU clock for nanosecond total time and `/proc/<pid>/task/<tid>/stat`
/// for kernel-mode time (and total fallback).
pub(crate) fn helper_thread_cpu_ns(host_pid: i32, host_tid: i32) -> (u64, u64) {
    if host_pid <= 0 || host_tid <= 0 {
        return (0, 0);
    }
    static TICK_NS: OnceLock<u64> = OnceLock::new();
    let tick_ns = *TICK_NS.get_or_init(|| {
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if hz > 0 {
            1_000_000_000u64 / (hz as u64)
        } else {
            10_000_000u64
        }
    });
    let (stat_total, sys_ns, single_thread) =
        std::fs::read_to_string(format!("/proc/{host_pid}/task/{host_tid}/stat"))
            .ok()
            .and_then(|raw| {
                let after = raw.get(raw.rfind(')')? + 1..)?;
                let mut fields = after.split_whitespace();
                let utime: u64 = fields.nth(11)?.parse().ok()?;
                let stime: u64 = fields.next()?.parse().ok()?;
                // Field 20 (num_threads) is 5 fields after field 15 (stime).
                let num_threads: u64 = fields.nth(4)?.parse().ok().unwrap_or(2);
                Some((
                    utime.saturating_add(stime).saturating_mul(tick_ns),
                    stime.saturating_mul(tick_ns),
                    num_threads == 1,
                ))
            })
            .unwrap_or((0, 0, false));
    // Linux allows cross-process POSIX process CPU clock (`MAKE_PROCESS_CPUCLOCK(pid, SCHED)` =
    // `(~pid << 3) | 2`) with nanosecond precision; use it whenever this helper has a single thread.
    let clk_total = if single_thread {
        let proc_clk = ((!(host_pid as u32) << 3) | 2u32) as libc::clockid_t;
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(proc_clk, &mut ts) } == 0 && ts.tv_sec >= 0 {
            Some((ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64))
        } else {
            None
        }
    } else {
        None
    };
    let total_ns = clk_total.unwrap_or(stat_total).max(sys_ns);
    (total_ns, sys_ns)
}

fn parse_maps_range_raw(range: &str) -> Option<(u64, u64)> {
    let (s_str, e_str) = range.split_once('-')?;
    let start = u64::from_str_radix(s_str, 16).ok()?;
    let end = u64::from_str_radix(e_str, 16).ok()?;
    (end > start).then_some((start, end))
}

/// Checks whether `fault_addr` is unmapped in `maps_raw` and the next VMA above it is a writable
/// `VM_GROWSDOWN` (`gd`) mapping in `smaps_raw`. Used only on the cold `process_vm_writev`
/// `EFAULT` path so `vm_write` can trigger Linux `expand_downwards()` without ever bypassing
/// write permissions on existing `PROT_READ`/`PROT_NONE` mappings.
fn next_vma_is_writable_growsdown(maps_raw: &str, smaps_raw: &str, fault_addr: u64) -> bool {
    let mut next_start: Option<u64> = None;
    for line in maps_raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(range), Some(perms)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Some((start, end)) = parse_maps_range_raw(range) else {
            continue;
        };
        if start >= GUEST_VA_LIMIT {
            break;
        }
        if start <= fault_addr && fault_addr < end {
            return false;
        }
        if start > fault_addr {
            if perms.as_bytes().get(1).is_none_or(|&b| b != b'w') {
                return false;
            }
            next_start = Some(start);
            break;
        }
    }
    let Some(target_start) = next_start else {
        return false;
    };
    let mut in_target = false;
    for line in smaps_raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        if let Some((start, _)) = parse_maps_range_raw(first)
            && parts.next().is_some()
        {
            if in_target {
                return false;
            }
            if start == target_start {
                in_target = true;
            } else if start > target_start {
                return false;
            }
            continue;
        }
        if in_target && let Some(rest) = line.strip_prefix("VmFlags:") {
            return rest.split_whitespace().any(|flag| flag == "gd");
        }
    }
    false
}

/// Expands a writable `MAP_GROWSDOWN` VMA downward to cover `fault_addr` via a 1-byte
/// `/proc/<host_pid>/mem` read (`expand_downwards()` enforces host `stack_guard_gap` and
/// `RLIMIT_STACK`) so a subsequent `process_vm_writev` retry succeeds with full write checks.
fn try_expand_growsdown_for_write(host_pid: i32, fault_addr: u64) -> bool {
    let Ok(maps_raw) = std::fs::read_to_string(format!("/proc/{host_pid}/maps")) else {
        return false;
    };
    let Ok(smaps_raw) = std::fs::read_to_string(format!("/proc/{host_pid}/smaps")) else {
        return false;
    };
    if !next_vma_is_writable_growsdown(&maps_raw, &smaps_raw, fault_addr) {
        return false;
    }
    let Ok(path) = CString::new(format!("/proc/{host_pid}/mem")) else {
        return false;
    };
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return false;
    }
    let mut byte = 0u8;
    let n = unsafe {
        libc::pread(
            fd,
            (&mut byte as *mut u8).cast(),
            1,
            fault_addr as libc::off_t,
        )
    };
    unsafe { libc::close(fd) };
    n == 1
}

pub(crate) fn vm_write(host_pid: i32, addr: u64, data: &[u8]) -> Result<(), Errno> {
    check_guest_va_range(addr, data.len())?;
    if data.is_empty() {
        return Ok(());
    }
    let mut done = 0usize;
    let mut expanded = false;
    while done < data.len() {
        let local = libc::iovec {
            iov_base: data[done..].as_ptr().cast_mut().cast(),
            iov_len: data.len() - done,
        };
        let remote_addr = addr.checked_add(done as u64).ok_or(Errno::EFAULT)?;
        let remote = libc::iovec {
            iov_base: remote_addr as *mut libc::c_void,
            iov_len: data.len() - done,
        };
        let n = unsafe { libc::process_vm_writev(host_pid, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            if !expanded && try_expand_growsdown_for_write(host_pid, remote_addr) {
                expanded = true;
                continue;
            }
            return Err(Errno::EFAULT);
        }
        done += n as usize;
        expanded = false;
    }
    Ok(())
}

/// Writes the longest writable leading prefix of `data` into `[addr, addr + data.len())` of the
/// native helper, attempting a single whole-buffer `vm_write` first and falling back to
/// page-granular writes only on fault (matching `Cx::write_user_partial`, callable off-BKL).
pub(crate) fn vm_write_partial(host_pid: i32, addr: u64, data: &[u8]) -> usize {
    if data.is_empty() || addr >= GUEST_VA_LIMIT {
        return 0;
    }
    if vm_write(host_pid, addr, data).is_ok() {
        return data.len();
    }
    let mut done = 0usize;
    while done < data.len() {
        let Some(at) = addr.checked_add(done as u64) else {
            break;
        };
        let n = ((appine_engine::PAGE_SIZE - at % appine_engine::PAGE_SIZE) as usize)
            .min(data.len() - done);
        if vm_write(host_pid, at, &data[done..done + n]).is_err() {
            break;
        }
        done += n;
    }
    done
}

/// Reads guest memory via `/proc/<host_pid>/mem` (`FOLL_FORCE`), allowing reads of `PROT_NONE`
/// pages and triggering `MAP_GROWSDOWN` expansion as Linux's `/proc/<pid>/mem` does.
pub(crate) fn vm_read_force(host_pid: i32, addr: u64, dst: &mut [u8]) -> Result<(), Errno> {
    if dst.is_empty() {
        return Ok(());
    }
    check_guest_va_range(addr, dst.len())?;
    let path = CString::new(format!("/proc/{host_pid}/mem")).map_err(|_| Errno::EFAULT)?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return vm_read(host_pid, addr, dst);
    }
    let mut done = 0usize;
    let mut res = Ok(());
    while done < dst.len() {
        let off = (addr + done as u64) as libc::off_t;
        let n = unsafe { libc::pread(fd, dst[done..].as_mut_ptr().cast(), dst.len() - done, off) };
        if n <= 0 {
            res = Err(Errno::EFAULT);
            break;
        }
        done += n as usize;
    }
    unsafe { libc::close(fd) };
    res
}

/// Result of one off-BKL chunked `pread` + `vm_write_partial` transfer batch
/// ([`pread_native_batch`]).
pub(crate) enum NativeReadBatch {
    /// Immediate EOF (`pread` returned 0 on the first chunk).
    Eof,
    /// Entire read fit in the first chunk within `inline_cap`; bytes live in `chunk[..k]`.
    InlineReady(usize),
    /// Transferred `bytes` to guest memory via `vm_write_partial` (`faulted` if a write faulted).
    Copied { bytes: usize, faulted: bool },
}

/// Executes one off-BKL regular-file read batch for a Tier 3 native helper: runs host `pread`
/// into `chunk`, returning `InlineReady(k)` when the complete read fits in a surviving SHM
/// `inline_out` capability (zero `process_vm_writev`), or streaming up to `batch_want` bytes via
/// `vm_write_partial` without contending on the kernel BKL.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pread_native_batch(
    host_pid: i32,
    host_fd: RawFd,
    chunk: &mut [u8],
    dst_va: u64,
    base_pos: u64,
    batch_want: usize,
    total_len: usize,
    inline_cap: usize,
) -> Result<NativeReadBatch, i32> {
    let first_want = batch_want.min(chunk.len());
    let k = appine_hal::pread(host_fd, &mut chunk[..first_want], base_pos)?;
    if k == 0 {
        return Ok(NativeReadBatch::Eof);
    }
    if inline_cap > 0 && k <= inline_cap && (k < first_want || k == total_len) {
        return Ok(NativeReadBatch::InlineReady(k));
    }
    let w = vm_write_partial(host_pid, dst_va, &chunk[..k]);
    if w < k {
        return Ok(NativeReadBatch::Copied {
            bytes: w,
            faulted: true,
        });
    }
    let mut copied = w;
    if k < first_want {
        return Ok(NativeReadBatch::Copied {
            bytes: copied,
            faulted: false,
        });
    }
    while copied < batch_want {
        let want = (batch_want - copied).min(chunk.len());
        let k = match appine_hal::pread(host_fd, &mut chunk[..want], base_pos + copied as u64) {
            Ok(0) => break,
            Ok(k) => k,
            Err(_) if copied > 0 => break,
            Err(e) => return Err(e),
        };
        let w = vm_write_partial(host_pid, dst_va.wrapping_add(copied as u64), &chunk[..k]);
        copied += w;
        if w < k {
            return Ok(NativeReadBatch::Copied {
                bytes: copied,
                faulted: true,
            });
        }
        if k < want {
            break;
        }
    }
    Ok(NativeReadBatch::Copied {
        bytes: copied,
        faulted: false,
    })
}

/// Writes guest memory via `/proc/<host_pid>/mem` (`FOLL_FORCE`), allowing writes to read-only or
/// `PROT_NONE` private mappings and triggering `MAP_GROWSDOWN` expansion as Linux does.
pub(crate) fn vm_write_force(host_pid: i32, addr: u64, data: &[u8]) -> Result<(), Errno> {
    if data.is_empty() {
        return Ok(());
    }
    check_guest_va_range(addr, data.len())?;
    let path = CString::new(format!("/proc/{host_pid}/mem")).map_err(|_| Errno::EFAULT)?;
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return vm_write(host_pid, addr, data);
    }
    let mut done = 0usize;
    let mut res = Ok(());
    while done < data.len() {
        let off = (addr + done as u64) as libc::off_t;
        let n = unsafe { libc::pwrite(fd, data[done..].as_ptr().cast(), data.len() - done, off) };
        if n <= 0 {
            res = Err(Errno::EFAULT);
            break;
        }
        done += n as usize;
    }
    unsafe { libc::close(fd) };
    res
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

fn send_ctrl_fds_flags(
    sock: RawFd,
    payload: &[u8],
    fds: &[RawFd],
    extra_flags: libc::c_int,
) -> Result<(), Errno> {
    #[repr(C, align(8))]
    struct CmsgBuf([u8; 320]);

    let iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut cbuf = CmsgBuf([0u8; 320]);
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

    let flags = libc::MSG_NOSIGNAL | extra_flags;
    loop {
        let n = unsafe { libc::sendmsg(sock, &msg, flags) };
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

fn send_ctrl_fds(sock: RawFd, payload: &[u8], fds: &[RawFd]) -> Result<(), Errno> {
    send_ctrl_fds_flags(sock, payload, fds, 0)
}

/// Duplicates `host_fd` into a `CLOEXEC` `OwnedFd` suitable for passing to the helper via
/// `ACT_MAP_FD`, returning `(fd, enforce_no_write)`. When `readonly_only` is true (read-only or
/// write-sealed `MAP_SHARED`), ensures helper-local `mprotect(PROT_WRITE)` cannot escalate
/// `VM_MAYWRITE`:
/// - already-`O_RDONLY` FDs are duplicated directly;
/// - write-sealed `memfd`s (`F_SEAL_WRITE | F_SEAL_FUTURE_WRITE`) are already kernel-enforced
///   non-writable on `MAP_SHARED` and also flagged `MAP_FD_FLAG_NO_WRITE` (avoiding
///   `/proc/self/fd/<fd>` opens, which Android SELinux forbids on `memfd_file`);
/// - unsealed `memfd`s avoid `/proc/self/fd` on Android (and fall back if `open` fails with
///   `EACCES`/`EPERM` elsewhere), enforcing read-only `mprotect` in the helper via
///   `MAP_FD_FLAG_NO_WRITE`;
/// - non-memfd writable FDs are reopened `O_RDONLY` through `/proc/self/fd/<fd>`.
fn dup_for_map(host_fd: RawFd, readonly_only: bool) -> Result<(OwnedFd, bool), Errno> {
    const F_SEAL_FUTURE_WRITE: libc::c_int = 0x0010;

    let mut enforce_no_write = false;
    if readonly_only {
        let fl = unsafe { libc::fcntl(host_fd, libc::F_GETFL) };
        if fl < 0 {
            return Err(Errno::EBADF);
        }
        if (fl & libc::O_ACCMODE) != libc::O_RDONLY {
            let seals = unsafe { libc::fcntl(host_fd, libc::F_GET_SEALS) };
            let is_memfd = seals >= 0;
            let write_sealed =
                is_memfd && (seals & (libc::F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0;
            if write_sealed || (is_memfd && cfg!(target_os = "android")) {
                // Write-sealed memfds already clear VM_MAYWRITE in the kernel, and Android SELinux
                // `untrusted_app` denies `{ open }` on `memfd_file`; enforce read-only in helper.
                enforce_no_write = true;
            } else {
                let path = format!("/proc/self/fd/{host_fd}\0");
                let ro =
                    unsafe { libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
                if ro >= 0 {
                    return Ok((unsafe { OwnedFd::from_raw_fd(ro) }, false));
                }
                if is_memfd {
                    enforce_no_write = true;
                } else {
                    return Err(Errno::EACCES);
                }
            }
        }
    }
    let duped = unsafe { libc::fcntl(host_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(last_errno(libc::EMFILE));
    }
    Ok((unsafe { OwnedFd::from_raw_fd(duped) }, enforce_no_write))
}

fn recv_ctrl_exact_with_fds_flags(
    sock: RawFd,
    dst: &mut [u8],
    extra_flags: libc::c_int,
) -> Result<(Option<OwnedFd>, Option<OwnedFd>), Errno> {
    #[repr(C, align(8))]
    struct CmsgBuf([u8; 64]);

    let iov = libc::iovec {
        iov_base: dst.as_mut_ptr().cast(),
        iov_len: dst.len(),
    };
    let mut cbuf = CmsgBuf([0u8; 64]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &iov as *const libc::iovec as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.0.as_mut_ptr().cast();
    msg.msg_controllen = cbuf.0.len() as _;
    let flags = libc::MSG_CMSG_CLOEXEC | extra_flags;
    loop {
        let n = unsafe { libc::recvmsg(sock, &mut msg, flags) };
        if n < 0 {
            let err = last_errno(libc::EIO);
            if err == Errno::EINTR {
                continue;
            }
            return Err(err);
        }
        let mut fd0: Option<OwnedFd> = None;
        let mut fd1: Option<OwnedFd> = None;
        let truncated = (msg.msg_flags & libc::MSG_CTRUNC) != 0;
        unsafe {
            let mut cm = libc::CMSG_FIRSTHDR(&msg);
            while !cm.is_null() {
                if (*cm).cmsg_level == libc::SOL_SOCKET && (*cm).cmsg_type == libc::SCM_RIGHTS {
                    let hdr_len = libc::CMSG_LEN(0) as usize;
                    let cmsg_len = (*cm).cmsg_len as usize;
                    if cmsg_len > hdr_len {
                        let data_len = cmsg_len - hdr_len;
                        let count = data_len / std::mem::size_of::<RawFd>();
                        let data_ptr = libc::CMSG_DATA(cm);
                        for i in 0..count {
                            let mut fd: RawFd = -1;
                            std::ptr::copy_nonoverlapping(
                                data_ptr.add(i * std::mem::size_of::<RawFd>()),
                                (&mut fd as *mut RawFd).cast::<u8>(),
                                std::mem::size_of::<RawFd>(),
                            );
                            if fd >= 0 {
                                if !truncated && fd0.is_none() {
                                    fd0 = Some(OwnedFd::from_raw_fd(fd));
                                } else if !truncated && fd1.is_none() {
                                    fd1 = Some(OwnedFd::from_raw_fd(fd));
                                } else {
                                    libc::close(fd);
                                }
                            }
                        }
                    }
                }
                cm = libc::CMSG_NXTHDR(&msg, cm);
            }
        }
        if truncated || n != dst.len() as isize {
            drop(fd0);
            drop(fd1);
            return Err(Errno::EIO);
        }
        return Ok((fd0, fd1));
    }
}

fn recv_ctrl_exact_with_optional_fd(sock: RawFd, dst: &mut [u8]) -> Result<Option<OwnedFd>, Errno> {
    recv_ctrl_exact_with_fds_flags(sock, dst, 0).map(|(fd0, _)| fd0)
}

#[inline]
fn as_wire_bytes<T: Copy>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), std::mem::size_of::<T>()) }
}

#[inline]
fn as_wire_bytes_mut<T: Copy>(val: &mut T) -> &mut [u8] {
    unsafe {
        std::slice::from_raw_parts_mut((val as *mut T).cast::<u8>(), std::mem::size_of::<T>())
    }
}

fn recv_ctrl_exact(sock: RawFd, dst: &mut [u8]) -> Result<(), Errno> {
    recv_ctrl_exact_with_optional_fd(sock, dst).map(|_| ())
}

fn recv_boot_ack(sock: RawFd) -> Result<(), Errno> {
    let mut st_bytes = [0u8; 4];
    recv_ctrl_exact(sock, &mut st_bytes)?;
    let status = i32::from_ne_bytes(st_bytes);
    if status < 0 {
        Err(Errno(-status))
    } else {
        Ok(())
    }
}

// ---- Shared memory allocation ----

struct ShmMapping {
    fd: OwnedFd,
    ptr: NonNull<NativeShm>,
    map_len: usize,
    /// Highest slot index whose pages may already be materialized in `fd` (updated when a
    /// recycled mapping is reset so `has_clean_tail` and `reset_for_reuse` stay exact across
    /// varying thread counts).
    slot_watermark: usize,
}

unsafe impl Send for ShmMapping {}
unsafe impl Sync for ShmMapping {}

#[inline]
unsafe fn volatile_copy_from_shm_raw(src: *const u8, dst_ptr: *mut u8, len: usize) {
    let mut i = 0usize;
    if (src as usize) & 7 == 0 {
        while i + 8 <= len {
            let w = unsafe { src.add(i).cast::<u64>().read_volatile() };
            unsafe { dst_ptr.add(i).cast::<u64>().write_unaligned(w) };
            i += 8;
        }
    }
    while i < len {
        unsafe { *dst_ptr.add(i) = src.add(i).read_volatile() };
        i += 1;
    }
}

#[inline]
unsafe fn volatile_copy_from_shm(src: *const u8, dst: &mut [u8]) {
    unsafe { volatile_copy_from_shm_raw(src, dst.as_mut_ptr(), dst.len()) };
}

#[inline]
unsafe fn volatile_copy_to_shm(src: &[u8], dst: *mut u8) {
    let mut i = 0usize;
    let len = src.len();
    let src_ptr = src.as_ptr();
    if (dst as usize) & 7 == 0 {
        while i + 8 <= len {
            let w = unsafe { src_ptr.add(i).cast::<u64>().read_unaligned() };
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
    fn last_map_seq(self) -> &'a AtomicU64 {
        unsafe { &*std::ptr::addr_of!((*self.ptr).last_map_seq) }
    }

    #[inline]
    fn read_last_map_va(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).last_map_va).read() }
    }

    #[inline]
    fn read_last_map_len(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).last_map_len).read() }
    }

    #[inline]
    fn read_last_map_commit_seq(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).last_map_commit_seq).read() }
    }

    #[inline]
    fn read_aux2(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).aux2).read() }
    }

    #[inline]
    fn read_aux3(self) -> u64 {
        unsafe { std::ptr::addr_of!((*self.ptr).aux3).read() }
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

    #[inline]
    fn read_inline_path_into(self, dst: &mut [u8; NATIVE_INLINE_PATH_MAX]) -> Option<u16> {
        unsafe {
            let flags = std::ptr::addr_of!((*self.ptr).inline_flags).read_volatile();
            let len = std::ptr::addr_of!((*self.ptr).inline_path_len).read_volatile();
            if (flags & INLINE_FLAG_PATH_VALID) != 0 && (len as usize) < NATIVE_INLINE_PATH_MAX {
                let src = std::ptr::addr_of!((*self.ptr).inline_path).cast::<u8>();
                volatile_copy_from_shm(src, &mut dst[..len as usize]);
                Some(len)
            } else {
                None
            }
        }
    }

    #[cfg(test)]
    fn read_inline_path(self) -> Option<([u8; NATIVE_INLINE_PATH_MAX], u16)> {
        let mut buf = [0u8; NATIVE_INLINE_PATH_MAX];
        let len = self.read_inline_path_into(&mut buf)?;
        Some((buf, len))
    }

    fn load_into_cpu(self, st: &mut CpuState) -> LazyRegs {
        unsafe {
            let rv = std::ptr::addr_of!((*self.ptr).regs_valid).read();
            let lazy = match rv {
                REGS_VALID_FULL => {
                    st.x = std::ptr::addr_of!((*self.ptr).x).read();
                    self.load_fp_into_cpu(st);
                    LazyRegs::None
                }
                REGS_VALID_GPRS => {
                    st.x = std::ptr::addr_of!((*self.ptr).x).read();
                    LazyRegs::FpOnly
                }
                other => {
                    debug_assert_eq!(other, REGS_VALID_NONE);
                    st.x[..6].copy_from_slice(&std::ptr::addr_of!((*self.ptr).args).read());
                    st.x[8] = std::ptr::addr_of!((*self.ptr).nr).read();
                    LazyRegs::GprsAndFp
                }
            };
            st.sp = std::ptr::addr_of!((*self.ptr).sp).read();
            st.pc = std::ptr::addr_of!((*self.ptr).pc).read();
            crate::ptrace::set_pstate(st, std::ptr::addr_of!((*self.ptr).pstate).read());
            lazy
        }
    }

    /// Materializes registers skipped during a lazy Fast-SVC RPC without overwriting
    /// kernel-updated `x[0]`, `x[8]`, `sp`, `pc`, or `pstate`.
    fn load_missing_regs_into_cpu(self, st: &mut CpuState, was_gprs_lazy: bool) {
        if was_gprs_lazy {
            unsafe {
                let x = std::ptr::addr_of!((*self.ptr).x).read();
                st.x[6] = x[6];
                st.x[7] = x[7];
                st.x[9..31].copy_from_slice(&x[9..31]);
            }
        }
        self.load_fp_into_cpu(st);
    }

    fn load_fp_into_cpu(self, st: &mut CpuState) {
        unsafe {
            st.tpidr_el0 = std::ptr::addr_of!((*self.ptr).tpidr).read();
            st.fpcr = std::ptr::addr_of!((*self.ptr).fpcr).read() as u64;
            st.fpsr = std::ptr::addr_of!((*self.ptr).fpsr).read() as u64;
            let v = std::ptr::addr_of!((*self.ptr).v).read();
            for i in 0..32 {
                st.v[i] = [v[i * 2], v[i * 2 + 1]];
            }
        }
    }

    fn store_gprs(self, st: &CpuState) {
        unsafe {
            std::ptr::addr_of_mut!((*self.ptr).x).write(st.x);
            std::ptr::addr_of_mut!((*self.ptr).sp).write(st.sp);
            std::ptr::addr_of_mut!((*self.ptr).pc).write(st.pc);
            std::ptr::addr_of_mut!((*self.ptr).pstate).write(crate::ptrace::pstate_of(st));
            std::ptr::addr_of_mut!((*self.ptr).regs_valid).write(REGS_VALID_GPRS);
        }
    }

    fn store_cpu(self, st: &CpuState) {
        self.store_gprs(st);
        unsafe {
            std::ptr::addr_of_mut!((*self.ptr).tpidr).write(st.tpidr_el0);
            std::ptr::addr_of_mut!((*self.ptr).fpcr).write(st.fpcr as u32);
            std::ptr::addr_of_mut!((*self.ptr).fpsr).write(st.fpsr as u32);
            let mut v = [0u64; 64];
            for i in 0..32 {
                v[i * 2] = st.v[i][0];
                v[i * 2 + 1] = st.v[i][1];
            }
            std::ptr::addr_of_mut!((*self.ptr).v).write(v);
            std::ptr::addr_of_mut!((*self.ptr).regs_valid).write(REGS_VALID_FULL);
        }
    }

    fn store_sigframe_vas(self, vas: &[u64]) {
        let count = vas.len().min(64);
        unsafe {
            let dst = std::ptr::addr_of_mut!((*self.ptr).v).cast::<u64>();
            for (i, &va) in vas[..count].iter().enumerate() {
                dst.add(i).write(va);
            }
        }
    }

    /// Returns true if untrusted shared memory advertises any inline input or output capability.
    #[inline]
    fn has_inline_io(self) -> bool {
        let raw_in_cnt = unsafe { std::ptr::addr_of!((*self.ptr).inline_in_cnt).read_volatile() };
        let raw_cap_cnt =
            unsafe { std::ptr::addr_of!((*self.ptr).inline_out_cap_cnt).read_volatile() };
        raw_in_cnt != 0 || raw_cap_cnt != 0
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
                if !s.is_valid_in()
                    || in_used
                        .checked_add(len)
                        .is_none_or(|end| end > NATIVE_INLINE_IN_MAX)
                {
                    continue;
                }
                io.in_buf.reserve(len);
                unsafe {
                    let src_base = std::ptr::addr_of!((*self.ptr).inline_in).cast::<u8>();
                    volatile_copy_from_shm_raw(
                        src_base.add(off),
                        io.in_buf.as_mut_ptr().add(in_used),
                        len,
                    );
                    io.in_buf.set_len(in_used + len);
                }
                io.in_slices[usize::from(io.in_cnt)] =
                    NativeInlineSlice::new(s.va, in_used as u16, s.len);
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
                if !s.is_valid_out_cap() {
                    continue;
                }
                let flags = s.flags & (INLINE_OUT_CAP_STATELESS | INLINE_OUT_CAP_MT_NONSTREAM);
                io.out_caps[usize::from(io.out_cap_cnt)] =
                    NativeInlineSlice::cap_with_flags(s.va, s.len, flags);
                io.out_cap_cnt += 1;
            }
        }
    }

    /// Copies a guest-staged inline input slice covering `[va, va + dst.len())` into `dst` using
    /// single volatile reads from untrusted shared memory, returning the initialized byte slice.
    fn find_inline_in_slice(self, va: u64, len: usize) -> Option<usize> {
        if len == 0 || len > NATIVE_INLINE_IN_MAX || !is_valid_inline_va(va, len) {
            return None;
        }
        let raw_in_cnt =
            usize::from(unsafe { std::ptr::addr_of!((*self.ptr).inline_in_cnt).read_volatile() });
        if raw_in_cnt == 0 || raw_in_cnt > NATIVE_INLINE_MAX_SLICES {
            return None;
        }
        for i in 0..raw_in_cnt {
            let s = unsafe { std::ptr::addr_of!((*self.ptr).inline_in_slices[i]).read_volatile() };
            if s.is_valid_in()
                && let Some(rel) = s.offset_of(va, len)
            {
                return Some(usize::from(s.off) + rel);
            }
        }
        None
    }

    fn has_inline_in_slice(self, va: u64, len: usize) -> bool {
        self.find_inline_in_slice(va, len).is_some()
    }

    fn read_inline_in_slice(self, va: u64, dst: &mut [std::mem::MaybeUninit<u8>]) -> Option<&[u8]> {
        let len = dst.len();
        let start = self.find_inline_in_slice(va, len)?;
        unsafe {
            let src_base = std::ptr::addr_of!((*self.ptr).inline_in).cast::<u8>();
            volatile_copy_from_shm_raw(src_base.add(start), dst.as_mut_ptr().cast::<u8>(), len);
            Some(std::slice::from_raw_parts(dst.as_ptr().cast::<u8>(), len))
        }
    }

    /// Returns `true` if untrusted shared memory advertises a valid single-threaded guest-probed
    /// output capability (`INLINE_OUT_CAP_PROBED`) covering `[va, va + len)`.
    fn has_inline_out_cap(self, va: u64, len: usize) -> bool {
        if len == 0 || len > NATIVE_INLINE_OUT_MAX || !is_valid_inline_va(va, len) {
            return false;
        }
        let raw_cap_cnt = usize::from(unsafe {
            std::ptr::addr_of!((*self.ptr).inline_out_cap_cnt).read_volatile()
        });
        if raw_cap_cnt == 0 || raw_cap_cnt > NATIVE_INLINE_MAX_SLICES {
            return false;
        }
        for i in 0..raw_cap_cnt {
            let s = unsafe { std::ptr::addr_of!((*self.ptr).inline_out_caps[i]).read_volatile() };
            if s.is_valid_out_cap() && s.is_probed_out_cap() && s.offset_of(va, len).is_some() {
                return true;
            }
        }
        false
    }

    /// Returns the longest inline output capability advertised in untrusted shared memory
    /// starting at `va` that is valid for a non-stream regular-file read (matching
    /// `Cx::surviving_native_inline_out_cap` with `allow_mt_nonstream = true`).
    fn nonstream_inline_out_cap(self, va: u64, multi_threaded: bool) -> usize {
        if !is_valid_inline_va(va, 1) {
            return 0;
        }
        let raw_cap_cnt = usize::from(unsafe {
            std::ptr::addr_of!((*self.ptr).inline_out_cap_cnt).read_volatile()
        });
        if raw_cap_cnt == 0 || raw_cap_cnt > NATIVE_INLINE_MAX_SLICES {
            return 0;
        }
        let mut best = 0usize;
        for i in 0..raw_cap_cnt {
            let s = unsafe { std::ptr::addr_of!((*self.ptr).inline_out_caps[i]).read_volatile() };
            if !s.is_valid_out_cap() {
                continue;
            }
            let allowed = if multi_threaded {
                s.is_stateless_out_cap() || s.is_mt_nonstream_out_cap()
            } else {
                true
            };
            if allowed {
                best = best.max(s.remaining_from(va));
            }
        }
        best.min(NATIVE_INLINE_OUT_MAX)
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
            std::ptr::addr_of_mut!((*self.ptr).reply_flags).write(REPLY_FLAG_INLINE_OUT);
        }
    }

    /// Writes a plain `ACT_RESUME(ret)` reply strictly inside Cache Line 0 (`action`, `ret`,
    /// `reply_flags = 0`), avoiding dirtying CL1/CL2 (`aux0..aux3`) and CL16 (`inline_*`).
    #[inline]
    fn write_resume_reply(self, ret: u64) {
        unsafe {
            std::ptr::addr_of_mut!((*self.ptr).action).write(ACT_RESUME);
            std::ptr::addr_of_mut!((*self.ptr).ret).write(ret);
            std::ptr::addr_of_mut!((*self.ptr).reply_flags).write(0);
        }
    }

    /// Stages the initial guest stack image (`<= BOOT_INLINE_STACK_MAX`) into `slots[0]`'s
    /// contiguous `inline_in..inline_out` buffer before `BOOT_CMD_MAP_STACK` so the helper copies
    /// it locally without a separate `process_vm_writev` + ACK round-trip.
    fn write_boot_inline_stack(self, bytes: &[u8]) {
        debug_assert!(bytes.len() <= BOOT_INLINE_STACK_MAX);
        unsafe {
            let dst = std::ptr::addr_of_mut!((*self.ptr).inline_in).cast::<u8>();
            volatile_copy_to_shm(bytes, dst);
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
        unsafe {
            std::ptr::addr_of_mut!((*self.ptr).action).write(action);
            std::ptr::addr_of_mut!((*self.ptr).ret).write(ret);
            std::ptr::addr_of_mut!((*self.ptr).aux_u32).write(aux_u32);
            std::ptr::addr_of_mut!((*self.ptr).reply_flags).write(0);
            std::ptr::addr_of_mut!((*self.ptr).aux0).write(aux0);
            std::ptr::addr_of_mut!((*self.ptr).aux1).write(aux1);
            std::ptr::addr_of_mut!((*self.ptr).aux2).write(aux2);
            std::ptr::addr_of_mut!((*self.ptr).aux3).write(aux3);
        }
    }

    #[inline]
    fn write_inline_resume(self, ret: u64, va: u64, data: &[u8]) {
        if !data.is_empty() && data.len() <= NATIVE_INLINE_OUT_MAX {
            unsafe {
                std::ptr::addr_of_mut!((*self.ptr).action).write(ACT_RESUME);
                std::ptr::addr_of_mut!((*self.ptr).ret).write(ret);
            }
            let mut slices = [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES];
            slices[0] = NativeInlineSlice::new(va, 0, data.len() as u16);
            self.write_inline_out(data, &slices, 1);
        } else {
            self.write_resume_reply(ret);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_map_fd_reply(
        self,
        ovl_hold_id: u64,
        aux_u32: u32,
        addr: u64,
        len: u64,
        offset: u64,
        flags: u64,
        map_seq: u64,
        pic_island_len: u64,
    ) {
        self.write_reply(ACT_MAP_FD, ovl_hold_id, aux_u32, addr, len, offset, flags);
        unsafe {
            std::ptr::addr_of_mut!((*self.ptr).aux4).write(map_seq);
            std::ptr::addr_of_mut!((*self.ptr).aux5).write(pic_island_len);
        }
    }

    #[inline]
    fn write_simple_reply(self, action: u32, ret: u64, aux0: u64) {
        self.write_reply(action, ret, 0, aux0, 0, 0, 0);
    }
}

impl ShmMapping {
    /// Writes the immutable SHM header fields and sets slot 0 to `SLOT_IDLE` (`Release`) so
    /// `NativeProc::new_with_reservation` never clobbers a forked child's early `RPC_FORK_DONE`.
    unsafe fn init_header_and_slot0(shm: *mut NativeShm) {
        unsafe {
            std::ptr::addr_of_mut!((*shm).hdr.magic).write(NATIVE_SHM_MAGIC);
            std::ptr::addr_of_mut!((*shm).hdr.version).write(NATIVE_SHM_VERSION);
            std::ptr::addr_of_mut!((*shm).hdr.max_slots).write(NATIVE_MAX_SLOTS as u32);
            (*std::ptr::addr_of!((*shm).hdr.id_valid)).store(0, Ordering::Release);
            (*std::ptr::addr_of!((*shm).slots[0].state)).store(SLOT_IDLE, Ordering::Release);
        }
    }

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
        // Slots 1..NATIVE_MAX_SLOTS start zeroed (`SLOT_FREE`).
        unsafe { Self::init_header_and_slot0(ptr.as_ptr()) };
        Ok(Self {
            fd,
            ptr,
            map_len,
            slot_watermark: 0,
        })
    }

    fn acquire() -> Result<Self, Errno> {
        acquire_shm_from(&SHM_POOL)
    }

    fn has_clean_tail(&self, clear_up_to_slot: usize) -> bool {
        let slots = (clear_up_to_slot + 1).min(NATIVE_MAX_SLOTS);
        let touched_end =
            std::mem::offset_of!(NativeShm, slots) + slots * std::mem::size_of::<NativeSlot>();
        let tail_start = touched_end.next_multiple_of(host_page_size() as usize);
        if tail_start >= self.map_len {
            return true;
        }
        // `SEEK_DATA` on Linux shmem/memfd returns `-1` / `ENXIO` iff zero pages exist in
        // `[tail_start, map_len)`, remaining exact even when `slots[0..=watermark]` is sparse.
        let r = unsafe {
            libc::lseek(
                self.fd.as_raw_fd(),
                tail_start as libc::off_t,
                libc::SEEK_DATA,
            )
        };
        if r < 0 {
            let err = last_errno(0);
            if err == Errno::ENXIO {
                return true;
            }
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(self.fd.as_raw_fd(), &mut st) } != 0 || st.st_blocks < 0 {
                return false;
            }
            return (st.st_blocks as u64).saturating_mul(512) <= tail_start as u64;
        }
        false
    }

    fn reset_for_reuse(&mut self, clear_up_to_slot: usize) {
        let clear_slots = (clear_up_to_slot + 1).min(NATIVE_MAX_SLOTS);
        self.slot_watermark = clear_slots - 1;
        // Zero only NativeShmHeader (64 B) plus the control/register/inline-header prefix
        // (`0..offset_of!(NativeSlot, inline_path)` = 1280 B) of each used slot; the 8448 B
        // inline payload buffers (`inline_path`/`inline_in`/`inline_out`) are only read when
        // their corresponding flags/counts in `0..1280` are non-zero, saving 87% zeroing work.
        let slot_ctrl_bytes = std::mem::offset_of!(NativeSlot, inline_path);
        unsafe {
            let shm = self.ptr.as_ptr();
            std::ptr::write_bytes(
                std::ptr::addr_of_mut!((*shm).hdr).cast::<u8>(),
                0,
                std::mem::size_of::<NativeShmHeader>(),
            );
            let slots_base = std::ptr::addr_of_mut!((*shm).slots) as *mut NativeSlot;
            for i in 0..clear_slots {
                std::ptr::write_bytes(slots_base.add(i).cast::<u8>(), 0, slot_ctrl_bytes);
            }
            Self::init_header_and_slot0(shm);
        }
    }

    fn hdr(&self) -> &NativeShmHeader {
        unsafe { &*std::ptr::addr_of!((*self.ptr.as_ptr()).hdr) }
    }

    /// Pre-populates `hdr.{ids, id_valid}` before the child helper starts executing guest code
    /// (used by both zero-handshake `fork()` and pipelined Zygote `execve()`).
    fn write_initial_ids(&self, ids: [u32; 6], valid: bool) {
        let hdr = self.hdr();
        for (slot_id, val) in hdr.ids.iter().zip(ids) {
            slot_id.store(val, Ordering::Relaxed);
        }
        if valid {
            hdr.id_valid.store(1, Ordering::Release);
        }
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

/// Bounded recycle pool of `NativeShm` `memfd` mappings for short-lived Tier 3 helpers.
const SHM_POOL_CAP: usize = 8;
/// Do not retain mappings whose high-water slot exceeded this bound (keeps pooled RSS tiny).
const SHM_POOL_MAX_SLOT_TO_RETAIN: usize = 8;

struct PooledShm {
    shm: ShmMapping,
    /// When `Some`, the last Zygote-spawned helper was still mid-exit at `NativeProc::drop`;
    /// `shm` may only be reused after `pidfd_is_exited` confirms `exit_mm` + `exit_files`.
    owner_pidfd: Option<OwnedFd>,
    clear_up_to_slot: usize,
}

static SHM_POOL: Mutex<Vec<PooledShm>> = Mutex::new(Vec::new());

fn pidfd_is_exited(pfd: &OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: pfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let r = unsafe { libc::poll(&mut p, 1, 0) };
    r > 0 && (p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
}

fn acquire_shm_from(pool: &Mutex<Vec<PooledShm>>) -> Result<ShmMapping, Errno> {
    loop {
        let candidate = {
            let mut entries = lock_unpoison(pool);
            entries
                .iter()
                .rposition(|e| e.owner_pidfd.is_none())
                .or_else(|| {
                    entries
                        .iter()
                        .rposition(|e| e.owner_pidfd.as_ref().is_some_and(pidfd_is_exited))
                })
                .map(|pos| entries.remove(pos))
        };
        let Some(mut entry) = candidate else {
            return ShmMapping::create();
        };
        drop(entry.owner_pidfd);
        let clear_up_to = entry.clear_up_to_slot.max(entry.shm.slot_watermark);
        if clear_up_to <= SHM_POOL_MAX_SLOT_TO_RETAIN && entry.shm.has_clean_tail(clear_up_to) {
            entry.shm.reset_for_reuse(clear_up_to);
            return Ok(entry.shm);
        }
        // Unexpected page allocation beyond `clear_up_to` or oversized watermark: drop and retry.
    }
}

fn recycle_shm_into(
    pool: &Mutex<Vec<PooledShm>>,
    shm: ShmMapping,
    owner_pidfd: Option<OwnedFd>,
    max_used_slot: usize,
) {
    let clear_up_to = max_used_slot.max(shm.slot_watermark);
    if clear_up_to > SHM_POOL_MAX_SLOT_TO_RETAIN {
        return;
    }
    let evicted = {
        let mut entries = lock_unpoison(pool);
        let evicted = if entries.len() >= SHM_POOL_CAP {
            Some(entries.remove(0))
        } else {
            None
        };
        entries.push(PooledShm {
            shm,
            owner_pidfd,
            clear_up_to_slot: clear_up_to,
        });
        evicted
    };
    drop(evicted);
}

fn recycle_shm(shm: ShmMapping, owner_pidfd: Option<OwnedFd>, max_used_slot: usize) {
    recycle_shm_into(&SHM_POOL, shm, owner_pidfd, max_used_slot);
}

/// Drains all recycled `NativeShm` mappings (called on `Machine::trim_memory` and OOM reclaim).
pub(crate) fn clear_shm_pool() {
    let drained = {
        let mut entries = lock_unpoison(&SHM_POOL);
        std::mem::take(&mut *entries)
    };
    drop(drained);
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

struct CtrlState {
    sock: OwnedFd,
    /// Number of runtime `SCM_RIGHTS` control messages sent after `BOOT_CMD_GO`; must match
    /// `shm.hdr().ctrl_rx_seq` before the next send so concurrent threads never interleave FDs.
    tx_seq: u32,
}

struct DeferredMapRecord {
    slot_idx: usize,
    seq: u64,
    offset: u64,
    name: Option<Vec<u8>>,
    ino: u64,
    shared_file_id: Option<(u64, u64)>,
    map_flags: u8,
    mnt: Option<crate::vfs::MountId>,
}

#[derive(Default)]
struct UnmapCommitState {
    contiguous_done: u32,
    out_of_order: Vec<u32>,
}

const UNMAP_SEQ_VALID_BIT: u64 = 1u64 << 32;
const FORK_BARRIER_NONE: u64 = 0;
const FORK_BARRIER_SET_BIT: u64 = 1u64 << 32;
const FORK_BARRIER_PENDING: u64 = 1u64 << 33;

#[inline]
fn decode_unmap_seq_tag(tag: u64) -> Option<u32> {
    ((tag & UNMAP_SEQ_VALID_BIT) != 0).then_some(tag as u32)
}

#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

/// Shared ownership of one running helper process (`libappine_native_guest.so`).
pub(crate) struct NativeProc {
    host_pid: i32,
    /// Live host thread TID for `process_vm_{readv,writev}` and `/proc/<tid>/maps`. Starts at
    /// `host_pid` (slot 0) and switches to another live helper slot's TID if slot 0 exits via
    /// `SYS_exit` while worker threads remain alive.
    live_host_tid: Arc<AtomicI32>,
    direct_child: bool,
    /// Optional race-free `pidfd` (created atomically via `CLONE_PIDFD` in Zygote) so liveness
    /// checks and `SIGKILL` on teardown can never target a reused host PID.
    pidfd: Option<OwnedFd>,
    explicit_max_procs: Option<usize>,
    fast_svc: bool,
    reaped: AtomicBool,
    slot_released: AtomicBool,
    clean_exit: AtomicBool,
    has_forked: AtomicBool,
    max_used_slot: AtomicUsize,
    exit_status: AtomicI32,
    active_threads: AtomicU32,
    shm: ManuallyDrop<ShmMapping>,
    /// Serializes all `SCM_RIGHTS` control-socket handshakes (`wait_ctrl_drained -> send_ctrl ->
    /// wake_guest_slot`, and `wait_slot_req` for `SyncRpc` / `ACT_FORK_PROC`) so concurrent
    /// threads never interleave FDs on `ctrl`.
    ctrl_op: Mutex<CtrlState>,
    has_deferred_maps: AtomicBool,
    /// Number of `SyncRpc` `ACT_MAP_FD` replies that have finished `RPC_MAP_DONE` and released
    /// `ctrl_op` but have not yet committed `native_record_map` / `native_unmap` under the BKL.
    sync_maps_in_flight: AtomicU32,
    /// Number of `execute_fork` handshakes active from `ACT_FORK_PROC` dispatch until `do_clone`
    /// finishes `drain_deferred_maps` + `mm.fork_native` under the BKL.
    fork_in_flight: AtomicU32,
    /// Exact pre-fork vs post-fork barrier for concurrent tracked-unmap RPCs:
    /// `FORK_BARRIER_NONE`, `FORK_BARRIER_PENDING`, or `FORK_BARRIER_SET_BIT | fork_unmap_seq`.
    fork_unmap_barrier: AtomicU64,
    /// Highest contiguous helper `unmap_tx_seq` whose BKL `native_unmap` has already committed.
    unmap_done_seq: AtomicU32,
    unmap_commits: Mutex<UnmapCommitState>,
    next_map_seq: AtomicU64,
    deferred_maps: Mutex<Vec<DeferredMapRecord>>,
    id_state: Mutex<IdCacheState>,
    slot_alloc: Mutex<[bool; NATIVE_MAX_SLOTS]>,
}

impl NativeProc {
    fn new_with_reservation(
        host_pid: i32,
        direct_child: bool,
        pidfd: Option<OwnedFd>,
        shm: ShmMapping,
        ctrl: OwnedFd,
        fast_svc: bool,
        reservation: ProcReservation,
    ) -> Arc<Self> {
        let explicit_max_procs = reservation.explicit_cap();
        reservation.commit();
        let mut slots = [false; NATIVE_MAX_SLOTS];
        slots[0] = true;
        Arc::new(Self {
            host_pid,
            live_host_tid: Arc::new(AtomicI32::new(host_pid)),
            direct_child,
            pidfd,
            explicit_max_procs,
            fast_svc,
            reaped: AtomicBool::new(false),
            slot_released: AtomicBool::new(false),
            clean_exit: AtomicBool::new(false),
            has_forked: AtomicBool::new(false),
            max_used_slot: AtomicUsize::new(0),
            exit_status: AtomicI32::new(-1),
            active_threads: AtomicU32::new(0),
            shm: ManuallyDrop::new(shm),
            ctrl_op: Mutex::new(CtrlState {
                sock: ctrl,
                tx_seq: 0,
            }),
            has_deferred_maps: AtomicBool::new(false),
            sync_maps_in_flight: AtomicU32::new(0),
            fork_in_flight: AtomicU32::new(0),
            fork_unmap_barrier: AtomicU64::new(FORK_BARRIER_NONE),
            unmap_done_seq: AtomicU32::new(0),
            unmap_commits: Mutex::new(UnmapCommitState::default()),
            next_map_seq: AtomicU64::new(0),
            deferred_maps: Mutex::new(Vec::new()),
            id_state: Mutex::new(IdCacheState::default()),
            slot_alloc: Mutex::new(slots),
        })
    }

    fn mark_unmap_committed(&self, seq: u32) {
        let mut st = lock_unpoison(&self.unmap_commits);
        let expected = st.contiguous_done.wrapping_add(1);
        if seq == expected {
            st.contiguous_done = seq;
            loop {
                let next = st.contiguous_done.wrapping_add(1);
                if let Some(pos) = st.out_of_order.iter().position(|&s| s == next) {
                    st.out_of_order.swap_remove(pos);
                    st.contiguous_done = next;
                } else {
                    break;
                }
            }
            self.unmap_done_seq
                .store(st.contiguous_done, Ordering::Release);
        } else if !seq_le(seq, st.contiguous_done) && !st.out_of_order.contains(&seq) {
            st.out_of_order.push(seq);
        }
    }

    fn alloc_map_seq(&self) -> u64 {
        loop {
            let next = self
                .next_map_seq
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            if next != 0 {
                return next;
            }
        }
    }

    fn push_deferred_map(&self, rec: DeferredMapRecord) {
        let mut list = lock_unpoison(&self.deferred_maps);
        list.retain(|r| r.slot_idx != rec.slot_idx);
        list.push(rec);
        self.has_deferred_maps.store(true, Ordering::Release);
    }

    fn discard_deferred_maps_for_slot(&self, slot_idx: usize) {
        if !self.has_deferred_maps.load(Ordering::Acquire) {
            return;
        }
        let mut list = lock_unpoison(&self.deferred_maps);
        list.retain(|r| r.slot_idx != slot_idx);
        if list.is_empty() {
            self.has_deferred_maps.store(false, Ordering::Release);
        }
    }

    /// Drains any completed non-pinned piggybacked `ACT_MAP_FD` results into `mm.native_maps`
    /// in ascending helper `last_map_commit_seq` order.
    /// Called under the BKL before syscall dispatch, `finish_deferred_reply`, `fork_native`, and
    /// `/proc/<pid>/maps` rendering.
    pub(crate) fn drain_deferred_maps(&self, mm: &mut crate::mm::Mm) {
        if !self.has_deferred_maps.load(Ordering::Acquire) {
            return;
        }
        let mut ready = Vec::new();
        {
            let mut list = lock_unpoison(&self.deferred_maps);
            // Repeat until a pass makes no progress so any earlier `commit_seq` whose
            // `g_mem_lock` release happened before a later entry we just observed is guaranteed
            // to be drained and sorted before applying `ready`.
            loop {
                let mut progressed = false;
                let mut i = 0;
                while i < list.len() {
                    let slot = self.shm.slot(list[i].slot_idx);
                    if slot.last_map_seq().load(Ordering::Acquire) == list[i].seq {
                        let va = slot.read_last_map_va() as i64;
                        let len = slot.read_last_map_len();
                        let commit_seq = slot.read_last_map_commit_seq();
                        let rec = list.swap_remove(i);
                        if va >= 0 && len > 0 {
                            ready.push((commit_seq, va as u64, len, rec));
                        }
                        progressed = true;
                    } else {
                        i += 1;
                    }
                }
                if !progressed {
                    break;
                }
            }
            if list.is_empty() {
                self.has_deferred_maps.store(false, Ordering::Release);
            }
        }
        if ready.len() > 1 {
            ready.sort_by_key(|(commit_seq, _, _, _)| *commit_seq);
        }
        for (commit_seq, va, len, rec) in ready {
            mm.native_record_map_full(
                va,
                len,
                rec.offset,
                rec.name,
                rec.ino,
                None,
                commit_seq,
                rec.shared_file_id,
                None,
                rec.map_flags,
                rec.mnt,
            );
        }
    }

    fn mark_clean_exit(&self) {
        self.clean_exit.store(true, Ordering::Release);
    }

    /// Releases this helper's `ACTIVE_PROCS` reservation idempotently. Called when the last
    /// `NativeThread` completes exit accounting (before `task::exit` -> `finish_group` wakes a
    /// waiting parent) and again in `Drop for NativeProc` for helpers dropped before any thread
    /// attached.
    fn release_proc_slot(&self) {
        if !self.slot_released.swap(true, Ordering::AcqRel) {
            ACTIVE_PROCS.fetch_sub(1, Ordering::AcqRel);
        }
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

    /// Records that `child_shm.hdr.{ids, id_valid}` were already pre-populated before
    /// `ACT_FORK_PROC` (zero-handshake `fork()`), keeping `id_state` synchronized for future
    /// `update_ppid` / `update_creds` calls without re-writing SHM.
    fn mark_ids_prepopulated(&self, disabled: bool) {
        let mut st = lock_unpoison(&self.id_state);
        st.populated = true;
        if disabled {
            st.disabled = true;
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

    /// Reaps private non-executable guest memory inside the helper process itself via
    /// `SIGUSR2` + `madvise(MADV_DONTNEED)`, avoiding host `process_madvise` which requires
    /// `CAP_SYS_NICE`.
    pub(crate) fn release_memory(&self) {
        let host_pid = self.host_pid;
        if host_pid <= 0 {
            return;
        }
        let hdr = self.shm.hdr();
        let req = loop {
            let cur = hdr.release_mem_seq.load(Ordering::Acquire);
            if cur & 1 != 0 {
                break cur;
            }
            let next = cur.wrapping_add(1);
            if hdr
                .release_mem_seq
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break next;
            }
        };
        let signal_helper = || -> bool {
            let tid = self.live_host_tid.load(Ordering::Acquire);
            if tid > 0
                && unsafe { libc::syscall(libc::SYS_tgkill, host_pid, tid, libc::SIGUSR2) } == 0
            {
                return true;
            }
            unsafe { libc::kill(host_pid, libc::SIGUSR2) == 0 }
        };
        if !signal_helper() {
            let _ = hdr.release_mem_seq.compare_exchange(
                req,
                req.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            return;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(50);
        let mut resent = false;
        while hdr.release_mem_seq.load(Ordering::Acquire) == req {
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            let rem = (deadline - now).min(std::time::Duration::from_millis(5));
            let ts = libc::timespec {
                tv_sec: rem.as_secs() as libc::time_t,
                tv_nsec: rem.subsec_nanos() as libc::c_long,
            };
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_futex,
                    &hdr.release_mem_seq as *const AtomicU32,
                    libc::FUTEX_WAIT,
                    req,
                    &ts as *const libc::timespec,
                    std::ptr::null::<u32>(),
                    0u32,
                )
            };
            if hdr.release_mem_seq.load(Ordering::Acquire) != req {
                return;
            }
            if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ETIMEDOUT) {
                if unsafe { libc::kill(host_pid, 0) } != 0 {
                    break;
                }
                if !resent {
                    resent = true;
                    let _ = signal_helper();
                }
            }
        }
        let _ = hdr.release_mem_seq.compare_exchange(
            req,
            req.wrapping_add(1),
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }

    /// Returns true if the helper thread `host_tid` is outside an RPC (`SLOT_IDLE`) and blocked
    /// in the host kernel (e.g. helper-local `SYS_futex`), so `/proc/<pid>/stat` reports `S`.
    /// Uses only atomic SHM loads and host procfs (safe to call from any thread under the BKL).
    pub(crate) fn is_tid_host_sleeping(&self, host_tid: i32) -> bool {
        if self.host_pid <= 0 || host_tid <= 0 {
            return false;
        }
        let mut found_idle = false;
        for i in 0..NATIVE_MAX_SLOTS {
            let slot = self.shm.slot(i);
            if slot.host_tid().load(Ordering::Acquire) == host_tid {
                found_idle = slot.state().load(Ordering::Acquire) == SLOT_IDLE;
                break;
            }
        }
        if !found_idle {
            return false;
        }
        let Ok(raw) =
            std::fs::read_to_string(format!("/proc/{}/task/{host_tid}/stat", self.host_pid))
        else {
            return false;
        };
        let Some(pos) = raw.rfind(')') else {
            return false;
        };
        matches!(raw.as_bytes().get(pos + 2), Some(b'S' | b'D'))
    }

    /// Kicks every helper thread currently outside an RPC (`SLOT_IDLE`), e.g. sleeping in a
    /// helper-local host `SYS_futex`, so it wakes and re-evaluates newly set `hdr_flags`.
    fn kick_idle_threads(&self) {
        if self.host_pid <= 0 {
            return;
        }
        for i in 0..NATIVE_MAX_SLOTS {
            let slot = self.shm.slot(i);
            if slot.state().load(Ordering::Acquire) == SLOT_IDLE {
                let htid = slot.host_tid().load(Ordering::Acquire);
                if htid > 0 {
                    kick_thread(self.host_pid, htid);
                }
            }
        }
    }

    /// Sets or clears a single `HDR_FLAG_*` bit with release semantics.
    fn set_hdr_flag(&self, bit: u32, enabled: bool) {
        if enabled {
            self.shm.hdr().hdr_flags.fetch_or(bit, Ordering::Release);
        } else {
            self.shm.hdr().hdr_flags.fetch_and(!bit, Ordering::Release);
        }
    }

    /// Latches a `HDR_FLAG_*` bit with `SeqCst` semantics and kicks idle helper threads on its
    /// `0 -> 1` transition so threads parked in host-local syscalls re-evaluate the new flag.
    fn enable_hdr_flag_and_kick(&self, bit: u32) {
        let prev = self.shm.hdr().hdr_flags.fetch_or(bit, Ordering::SeqCst);
        if (prev & bit) == 0 {
            self.kick_idle_threads();
        }
    }

    /// Disables all helper-local non-memory syscalls and the Fast-SVC ID cache so guest `seccomp`
    /// filters and `ptrace` tracers observe every syscall in `core/kernel`.
    pub(crate) fn disable_local_syscalls(&self) {
        self.disable_id_cache();
        self.enable_hdr_flag_and_kick(HDR_FLAG_NO_LOCAL_SYSCALLS);
    }

    /// Updates `HDR_FLAG_TIME_NS_OFFSETS` to reflect whether this process's time namespace has
    /// non-zero monotonic/boottime offsets.
    pub(crate) fn sync_time_ns_offsets(&self, has_offsets: bool) {
        self.set_hdr_flag(HDR_FLAG_TIME_NS_OFFSETS, has_offsets);
    }

    /// Switches classic `SYS_futex` onto `core/kernel`'s futex queue once a process uses `futex2`,
    /// `futex_waitv`, or PI futexes so all futex waiters share one queue.
    pub(crate) fn enable_kernel_futex(&self) {
        self.enable_hdr_flag_and_kick(HDR_FLAG_KERNEL_FUTEX);
    }

    pub(crate) fn has_no_local_syscalls(&self) -> bool {
        (self.shm.hdr().hdr_flags.load(Ordering::Acquire) & HDR_FLAG_NO_LOCAL_SYSCALLS) != 0
    }

    pub(crate) fn uses_kernel_futex(&self) -> bool {
        (self.shm.hdr().hdr_flags.load(Ordering::Acquire)
            & (HDR_FLAG_KERNEL_FUTEX | HDR_FLAG_NO_LOCAL_SYSCALLS))
            != 0
    }

    pub(crate) fn sync_mcl_future(&self, enabled: bool) {
        self.set_hdr_flag(HDR_FLAG_MCL_FUTURE, enabled);
    }

    pub(crate) fn sync_read_implies_exec(&self, enabled: bool) {
        self.set_hdr_flag(HDR_FLAG_READ_IMPLIES_EXEC, enabled);
    }

    pub(crate) fn sync_mdwe(&self, enabled: bool) {
        self.set_hdr_flag(HDR_FLAG_MDWE, enabled);
    }

    /// Returns the shared live host TID atomic used by `Mm` for `process_vm_{readv,writev}` and
    /// `/proc/<tid>/maps`.
    pub(crate) fn live_host_tid(&self) -> Arc<AtomicI32> {
        Arc::clone(&self.live_host_tid)
    }

    /// Updates `live_host_tid` when `exiting_slot` is leaving or a new slot has published `htid`.
    fn refresh_live_tid(&self, exiting_slot: Option<usize>) {
        let cur = self.live_host_tid.load(Ordering::Acquire);
        let cur_dead = exiting_slot.is_some_and(|s| {
            let t = self.shm.slot(s).host_tid().load(Ordering::Acquire);
            t == cur || (s == 0 && cur == self.host_pid)
        });
        if !cur_dead && cur > 0 {
            return;
        }
        for i in 0..NATIVE_MAX_SLOTS {
            if Some(i) == exiting_slot {
                continue;
            }
            let slot = self.shm.slot(i);
            if slot.state().load(Ordering::Acquire) != SLOT_FREE {
                let t = slot.host_tid().load(Ordering::Acquire);
                if t > 0 {
                    self.live_host_tid.store(t, Ordering::Release);
                    return;
                }
            }
        }
    }

    fn note_live_tid(&self, htid: i32) {
        if htid <= 0 {
            return;
        }
        let slot0 = self.shm.slot(0);
        if slot0.state().load(Ordering::Acquire) == SLOT_FREE
            && self.live_host_tid.load(Ordering::Acquire) == self.host_pid
        {
            self.live_host_tid.store(htid, Ordering::Release);
        }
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
                            self.max_used_slot.fetch_max(i, Ordering::AcqRel);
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
        self.discard_deferred_maps_for_slot(idx);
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
        self.release_proc_slot();
        if self.host_pid > 0 && !self.reaped.swap(true, Ordering::AcqRel) {
            // Never SIGKILL a non-direct forked helper that already received a clean
            // ACT_EXIT_GROUP: its PID may already have been reaped by host init and reused.
            let skip_kill = !self.direct_child && self.clean_exit.load(Ordering::Acquire);
            if !skip_kill {
                if let Some(ref pfd) = self.pidfd {
                    let rc = unsafe {
                        libc::syscall(
                            libc::SYS_pidfd_send_signal,
                            pfd.as_raw_fd(),
                            libc::SIGKILL,
                            std::ptr::null::<libc::siginfo_t>(),
                            0u32,
                        )
                    };
                    if rc < 0 && last_errno(0) == Errno::ENOSYS {
                        unsafe {
                            libc::kill(self.host_pid, libc::SIGKILL);
                        }
                    }
                } else {
                    unsafe {
                        libc::kill(self.host_pid, libc::SIGKILL);
                    }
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
        let shm = unsafe { ManuallyDrop::take(&mut self.shm) };
        let max_used = self.max_used_slot.load(Ordering::Acquire);
        if self.host_pid > 0
            && !self.has_forked.load(Ordering::Acquire)
            && max_used <= SHM_POOL_MAX_SLOT_TO_RETAIN
        {
            if self.direct_child {
                recycle_shm(shm, None, max_used);
            } else if let Some(pfd) = self.pidfd.take() {
                let owner_pidfd = (!pidfd_is_exited(&pfd)).then_some(pfd);
                recycle_shm(shm, owner_pidfd, max_used);
            } else if unsafe { libc::kill(self.host_pid, 0) } != 0 && last_errno(0) == Errno::ESRCH
            {
                recycle_shm(shm, None, max_used);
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

/// Parameters for staging a file- or memfd-backed `ACT_MAP_FD` mapping from `syscall::mem::mmap`
/// or `syscall::ipc::shmat`.
pub(crate) struct MapFdArgs {
    pub host_fd: RawFd,
    pub readonly_only: bool,
    pub no_exec: bool,
    pub addr: u64,
    pub len: u64,
    pub prot: u32,
    pub flags: u32,
    pub offset: u64,
    pub label: Option<(Option<Vec<u8>>, u64)>,
    pub pinned: Option<Arc<dyn crate::gpu::Mapping>>,
    pub ovl_hold_id: u64,
    pub scan_fast_svc: bool,
    pub fixed_overlaps_pinned: bool,
    pub allow_exec_cache: bool,
    pub shm: Option<crate::ipc::ShmKey>,
    pub mnt: Option<crate::vfs::MountId>,
}

enum MapFdSource {
    CachedExec(ExecMemfd),
    DeferredExec {
        fd: OwnedFd,
        epoch: u64,
        patched: bool,
    },
    Direct(OwnedFd),
}

struct PendingMapFd {
    source: MapFdSource,
    addr: u64,
    len: u64,
    prot: u32,
    flags: u32,
    offset: u64,
    label: Option<(Option<Vec<u8>>, u64)>,
    pinned: Option<Arc<dyn crate::gpu::Mapping>>,
    ovl_hold_id: u64,
    scan_fast_svc: bool,
    no_write: bool,
    no_exec: bool,
    shared_file_id: Option<(u64, u64)>,
    shm: Option<crate::ipc::ShmKey>,
    map_flags: u8,
    mnt: Option<crate::vfs::MountId>,
    ack_mode: MapAckMode,
}

/// Pending specialized reply queued by a syscall handler (`mmap`, `shmat`, `shmdt`, `clone`) to
/// be delivered to the helper by `run_loop`.
enum PendingAction {
    MapFd(PendingMapFd),
    MapAnon {
        addr: u64,
        len: u64,
        prot: u32,
        flags: u32,
    },
    Unmap {
        addr: u64,
        len: u64,
    },
    MlockOp {
        sys_nr: u32,
        addr: u64,
        len: u64,
        flags: u64,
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

struct ForkResume {
    stack: u64,
    tls: Option<u64>,
}

/// Which register subsets remained uncopied in the native helper for the active RPC.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum LazyRegs {
    /// Full GPRs + FP/NEON + `TPIDR_EL0` are loaded in `CpuState`.
    #[default]
    None,
    /// GPRs/SP/PC/PSTATE are loaded; FP/NEON + `TPIDR_EL0` stay live in helper hardware.
    FpOnly,
    /// Only `args[0..5]`, `nr` (`x[8]`), `sp`, `pc`, `pstate` are loaded; `x[6..8]`, `x[9..31]`,
    /// and FP/NEON + `TPIDR_EL0` stay live in helper `fast_frame`/hardware.
    GprsAndFp,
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
    /// Present if this thread was created by `fork()`/`clone()` without `CLONE_VM` and must first
    /// receive the child's `RPC_FORK_DONE` and reply `ACT_RESUME(0)` (with optional SP/TLS).
    pending_fork_resume: Option<ForkResume>,
    /// True if this thread currently has a helper thread blocked waiting for an RPC reply.
    in_rpc: bool,
    /// Which registers were skipped during the active Fast-SVC RPC (`REGS_VALID_{GPRS,NONE}`).
    lazy_regs: LazyRegs,
    /// Guest `k_fpsimd_ctx` VAs written by `signal::setup_frame` while `lazy_regs == FpOnly`, to be
    /// populated by the helper from live hardware FP/NEON registers on `ACT_DELIVER_SIG`.
    lazy_fp_sigframes: Vec<u64>,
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
        pending_fork_resume: Option<ForkResume>,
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
            lazy_regs: LazyRegs::None,
            lazy_fp_sigframes: Vec::new(),
            pending_action: None,
        }
    }

    pub(crate) fn new_main(proc: Arc<NativeProc>) -> Self {
        Self::new(proc, 0, false, false, None)
    }

    pub(crate) fn new_fork_child(proc: Arc<NativeProc>, stack: u64, tls: Option<u64>) -> Self {
        Self::new(proc, 0, false, false, Some(ForkResume { stack, tls }))
    }

    pub(crate) fn new_fork_child_fast(proc: Arc<NativeProc>) -> Self {
        Self::new(proc, 0, false, false, None)
    }

    pub(crate) fn new_clone_child(proc: Arc<NativeProc>, slot_idx: usize, shared_tg: bool) -> Self {
        Self::new(proc, slot_idx, shared_tg, true, None)
    }

    pub(crate) fn proc(&self) -> &Arc<NativeProc> {
        &self.proc
    }

    pub(crate) fn has_pending_action(&self) -> bool {
        self.pending_action.is_some()
    }

    pub(crate) fn note_lazy_fp_sigframe(&mut self, fpsimd_va: u64) {
        if self.lazy_regs == LazyRegs::FpOnly {
            self.lazy_fp_sigframes.push(fpsimd_va);
        }
    }

    fn take_lazy_regs(&mut self) -> (LazyRegs, Vec<u64>) {
        let lazy = self.lazy_regs;
        self.lazy_regs = LazyRegs::None;
        (lazy, std::mem::take(&mut self.lazy_fp_sigframes))
    }

    pub(crate) fn alloc_child_slot(&self) -> Option<usize> {
        self.proc.alloc_slot()
    }

    pub(crate) fn stage_map_fd(&mut self, args: MapFdArgs) -> Result<(), Errno> {
        let MapFdArgs {
            host_fd,
            readonly_only,
            no_exec,
            addr,
            len,
            prot,
            flags,
            offset,
            label,
            pinned,
            ovl_hold_id,
            scan_fast_svc,
            fixed_overlaps_pinned,
            allow_exec_cache,
            shm,
            mnt,
        } = args;
        let shared_file_id = if (flags & crate::mm::flags::MAP_SHARED) != 0 {
            appine_hal::fstat(host_fd)
                .ok()
                .map(|st| (st.st_dev, st.st_ino))
        } else {
            None
        };
        let ack_mode = map_fd_ack_mode(
            pinned.is_some() || shm.is_some(),
            fixed_overlaps_pinned,
            ovl_hold_id != 0,
            label.is_some() || shared_file_id.is_some() || mnt.is_some(),
        );
        let scan_fast_svc = scan_fast_svc && self.proc.fast_svc;
        let page = host_page_size();
        let aligned = len.checked_next_multiple_of(page).unwrap_or(0);
        let base_exec_cache_ok = allow_exec_cache
            && !MEMFD_EXEC_BLOCKED.load(Ordering::Acquire)
            && pinned.is_none()
            && !readonly_only
            && !no_exec
            && (prot & appine_engine::prot::EXEC) != 0
            && (flags & crate::mm::flags::MAP_PRIVATE) != 0
            && offset.is_multiple_of(page)
            && aligned > 0;
        let want_patched_exec = base_exec_cache_ok
            && scan_fast_svc
            && (prot & appine_engine::prot::WRITE) == 0
            && aligned <= FAST_SVC_PIC_MAX_SEG_BYTES;
        let want_unpatched_exec =
            base_exec_cache_ok && !scan_fast_svc && aligned <= EXEC_CACHE_MAX_SEG_BYTES;

        let (source, no_write) = if want_patched_exec {
            if let Some(cached) = exec_memfd_try_get_patched(host_fd, offset, len, offset, len) {
                (MapFdSource::CachedExec(cached), false)
            } else {
                let epoch = exec_cache_epoch();
                let (fd, _) = dup_for_map(host_fd, false)?;
                (
                    MapFdSource::DeferredExec {
                        fd,
                        epoch,
                        patched: true,
                    },
                    false,
                )
            }
        } else if want_unpatched_exec {
            if let Some(cached) = exec_memfd_try_get(host_fd, offset, len) {
                (MapFdSource::CachedExec(cached), false)
            } else {
                // Capture EXEC_CACHE_EPOCH under the BKL and dup host_fd so off-BKL memfd
                // population aborts if any clean store inode becomes dirty during pread.
                let epoch = exec_cache_epoch();
                let (fd, _) = dup_for_map(host_fd, false)?;
                (
                    MapFdSource::DeferredExec {
                        fd,
                        epoch,
                        patched: false,
                    },
                    false,
                )
            }
        } else {
            let (fd, no_write) = dup_for_map(host_fd, readonly_only)?;
            (MapFdSource::Direct(fd), no_write)
        };

        let mut map_flags = 0u8;
        if no_exec {
            map_flags |= crate::mm::NATIVE_MAP_NO_EXEC;
        }
        if readonly_only {
            map_flags |= crate::mm::NATIVE_MAP_NO_WRITE;
        }
        if (flags & crate::mm::flags::MAP_SHARED) != 0 && !readonly_only {
            map_flags |= crate::mm::NATIVE_MAP_WRITABLE_SHARED;
        }
        if shm.is_some()
            || label
                .as_ref()
                .and_then(|(n, _)| n.as_deref())
                .is_some_and(|n| n.starts_with(b"/memfd:") || n.starts_with(b"/SYSV"))
        {
            map_flags |= crate::mm::NATIVE_MAP_SHMEM;
        }

        self.pending_action = Some(PendingAction::MapFd(PendingMapFd {
            source,
            addr,
            len,
            prot,
            flags,
            offset,
            label,
            pinned,
            ovl_hold_id,
            scan_fast_svc,
            no_write,
            no_exec,
            shared_file_id,
            shm,
            map_flags,
            mnt,
            ack_mode,
        }));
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

    pub(crate) fn stage_unmap(&mut self, addr: u64, len: u64) {
        self.pending_action = Some(PendingAction::Unmap { addr, len });
    }

    pub(crate) fn stage_mlock_op(&mut self, sys_nr: u32, addr: u64, len: u64, flags: u64) {
        self.pending_action = Some(PendingAction::MlockOp {
            sys_nr,
            addr,
            len,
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
            self.proc.refresh_live_tid(Some(self.slot_idx));
            if self.proc.active_threads.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.proc.release_proc_slot();
            }
        }
    }

    /// Ensures thread accounting (and `ACTIVE_PROCS` when this is the last thread of the helper)
    /// is released under the BKL before `task::exit` calls `finish_group` and wakes `wait4`.
    pub(crate) fn release_for_exit(&mut self) {
        self.release_accounting();
    }

    fn reply_exit(&mut self, allow_group_exit: bool, clear_tid: u64, robust_wakes: &[u64]) {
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
            let slot = self.proc.shm.slot(self.slot_idx);
            let w0 = robust_wakes.first().copied().unwrap_or(0);
            let w1 = robust_wakes.get(1).copied().unwrap_or(0);
            let w2 = robust_wakes.get(2).copied().unwrap_or(0);
            let w3 = robust_wakes.get(3).copied().unwrap_or(0);
            slot.write_reply(
                act,
                0,
                0,
                if act == ACT_EXIT_GROUP { 0 } else { clear_tid },
                w0,
                w1,
                w2,
            );
            unsafe {
                std::ptr::addr_of_mut!((*slot.ptr).aux4).write(w3);
            }
            wake_guest_slot(slot);
            self.in_rpc = false;
        }
    }

    /// Terminates the old helper cleanly when `execve` replaces this task's address space,
    /// returning the `Send` `Arc<NativeProc>` so the caller can drop the last reference (and any
    /// blocking `waitpid`) outside the BKL.
    pub(crate) fn finish_for_exec_into_proc(mut self) -> Arc<NativeProc> {
        self.reply_exit(true, 0, &[]);
        self.pending_action = None;
        self.release_accounting();
        let proc = self.proc.clone();
        drop(self);
        proc
    }
}

/// Waits until the helper has dequeued all prior runtime `SCM_RIGHTS` control messages
/// (`hdr.ctrl_rx_seq == expected_seq`). Uncontended calls return in a single atomic load;
/// contended multi-threaded callers wait briefly for the prior fire-and-forget `ACT_MAP_FD`'s
/// `recv_ctrl` before enqueueing another FD, preventing cross-thread FD interleaving.
/// Caller must hold `proc.ctrl_op`.
fn wait_ctrl_drained(proc: &NativeProc, expected_seq: u32) -> bool {
    let hdr = proc.shm.hdr();
    if hdr.ctrl_rx_seq.load(Ordering::Acquire) == expected_seq {
        return true;
    }
    loop {
        for _ in 0..256 {
            if hdr.ctrl_rx_seq.load(Ordering::Acquire) == expected_seq {
                return true;
            }
            std::hint::spin_loop();
        }
        hdr.ctrl_rx_wait.store(1, Ordering::SeqCst);
        let cur = hdr.ctrl_rx_seq.load(Ordering::SeqCst);
        if cur == expected_seq {
            hdr.ctrl_rx_wait.store(0, Ordering::Relaxed);
            return true;
        }
        if helper_exited(proc) {
            hdr.ctrl_rx_wait.store(0, Ordering::Relaxed);
            return hdr.ctrl_rx_seq.load(Ordering::Acquire) == expected_seq;
        }
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 50_000_000,
        };
        unsafe {
            libc::syscall(
                libc::SYS_futex,
                &hdr.ctrl_rx_seq as *const AtomicU32,
                libc::FUTEX_WAIT,
                cur,
                &ts as *const libc::timespec,
                std::ptr::null::<u32>(),
                0u32,
            );
        }
        hdr.ctrl_rx_wait.store(0, Ordering::Relaxed);
    }
}

struct SyncMapFlightGuard<'a>(&'a NativeProc);

impl<'a> SyncMapFlightGuard<'a> {
    fn new(proc: &'a NativeProc) -> Self {
        proc.sync_maps_in_flight.fetch_add(1, Ordering::AcqRel);
        Self(proc)
    }
}

impl Drop for SyncMapFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.sync_maps_in_flight.fetch_sub(1, Ordering::Release);
    }
}

struct UnmapCommitGuard<'a>(&'a NativeProc, u32);

impl<'a> UnmapCommitGuard<'a> {
    fn new(proc: &'a NativeProc, seq: u32) -> Self {
        Self(proc, seq)
    }
}

impl Drop for UnmapCommitGuard<'_> {
    fn drop(&mut self) {
        self.0.mark_unmap_committed(self.1);
    }
}

/// RAII guard keeping `proc.fork_in_flight` non-zero and `proc.fork_unmap_barrier` armed from
/// `ACT_FORK_PROC` dispatch until `do_clone` finishes `drain_deferred_maps` + `mm.fork_native`
/// under the BKL.
pub(crate) struct ForkFlightGuard(Arc<NativeProc>);

impl ForkFlightGuard {
    fn begin(proc: Arc<NativeProc>) -> Self {
        proc.fork_in_flight.fetch_add(1, Ordering::AcqRel);
        proc.fork_unmap_barrier
            .store(FORK_BARRIER_PENDING, Ordering::Release);
        Self(proc)
    }

    fn publish_unmap_seq(&self, fork_unmap_seq: u32) {
        self.0.fork_unmap_barrier.store(
            FORK_BARRIER_SET_BIT | u64::from(fork_unmap_seq),
            Ordering::Release,
        );
    }
}

impl Drop for ForkFlightGuard {
    fn drop(&mut self) {
        self.0
            .fork_unmap_barrier
            .store(FORK_BARRIER_NONE, Ordering::Release);
        self.0.fork_in_flight.fetch_sub(1, Ordering::Release);
    }
}

/// Polls `ready` with spin -> yield -> 1 ms sleep backoff until it becomes true or the helper
/// exits. Returns the final `ready()` value (always `true` when unblocked normally).
#[inline]
fn wait_until_or_helper_exited(proc: &NativeProc, mut ready: impl FnMut() -> bool) -> bool {
    if ready() {
        return true;
    }
    let mut attempt = 0u32;
    loop {
        if ready() {
            return true;
        }
        if helper_exited(proc) {
            return ready();
        }
        if attempt < 256 {
            std::hint::spin_loop();
        } else if attempt < 512 {
            std::thread::yield_now();
        } else {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Waits off-BKL before a tracked-unmap RPC (`RPC_UNMAP_NOTIFY` or `SYS_munmap`) acquires the BKL:
/// - No fork in flight: single atomic load fast path.
/// - `FORK_BARRIER_PENDING`: waits for `RPC_FORK_DONE` to report `fork_unmap_seq`.
/// - Pre-fork unmap (`seq <= fork_unmap_seq`): proceeds immediately so `fork_native` sees it.
/// - Post-fork unmap (`seq > fork_unmap_seq`): waits until `fork_native` completes and drops
///   `ForkFlightGuard` so the unmap mutates only the parent `Mm` and never strips the child's map.
fn wait_unmap_fork_barrier(proc: &NativeProc, seq: u32) {
    wait_until_or_helper_exited(proc, || {
        let barrier = proc.fork_unmap_barrier.load(Ordering::Acquire);
        barrier == FORK_BARRIER_NONE
            || ((barrier & FORK_BARRIER_SET_BIT) != 0 && seq_le(seq, barrier as u32))
    });
}

/// Waits off-BKL until every pre-fork tracked unmap (`<= fork_unmap_seq`) has committed its
/// `mm.native_unmap` under the BKL before `do_clone` snapshots `mm.fork_native`.
fn wait_pre_fork_unmaps_committed(proc: &NativeProc, fork_unmap_seq: u32) -> bool {
    wait_until_or_helper_exited(proc, || {
        seq_ge(proc.unmap_done_seq.load(Ordering::Acquire), fork_unmap_seq)
    })
}

/// Waits off-BKL (under `proc.ctrl_op`) until any completed `execute_fork` has drained pre-fork
/// deferred maps and snapshotted `mm.fork_native` under the BKL, so no post-fork `ACT_MAP_FD` can
/// leak into `child_mm.native_maps`.
fn wait_fork_settled(proc: &NativeProc) -> bool {
    wait_until_or_helper_exited(proc, || proc.fork_in_flight.load(Ordering::Acquire) == 0)
}

/// Waits until every in-flight `DeferredPiggyback` `ACT_MAP_FD` on `proc` has published its
/// `last_map_seq`, every completed `SyncRpc` `ACT_MAP_FD` has committed its `mm.native_maps`
/// update under the BKL, and any in-flight `execute_fork` snapshot has completed. Called strictly
/// off-BKL while holding `proc.ctrl_op` (nothing holding the BKL ever acquires `proc.ctrl_op`).
fn wait_all_deferred_maps_done(proc: &NativeProc) -> bool {
    if !proc.has_deferred_maps.load(Ordering::Acquire)
        && proc.sync_maps_in_flight.load(Ordering::Acquire) == 0
        && proc.fork_in_flight.load(Ordering::Acquire) == 0
    {
        return true;
    }
    let pending: Vec<(usize, u64)> = if proc.has_deferred_maps.load(Ordering::Acquire) {
        let list = lock_unpoison(&proc.deferred_maps);
        list.iter().map(|r| (r.slot_idx, r.seq)).collect()
    } else {
        Vec::new()
    };
    wait_until_or_helper_exited(proc, || {
        proc.sync_maps_in_flight.load(Ordering::Acquire) == 0
            && proc.fork_in_flight.load(Ordering::Acquire) == 0
            && pending.iter().all(|&(sidx, seq)| {
                proc.shm.slot(sidx).last_map_seq().load(Ordering::Acquire) == seq
            })
    })
}

/// Pre-computed child metadata passed into [`execute_fork`] before `ACT_FORK_PROC`.
#[derive(Clone, Copy)]
pub(crate) struct ForkChildInit {
    pub fast_resume: bool,
    pub ids: [u32; 6],
    pub mdwe: bool,
    pub read_implies_exec: bool,
    pub time_ns_offsets: bool,
}

/// Performs the synchronous `fork()` handshake with the parent helper (called outside BKL).
/// Serializes `proc.ctrl_op` across `wait_ctrl_drained -> wait_all_deferred_maps_done ->
/// send_ctrl -> wake_guest_slot -> wait_slot_req`, returns a [`ForkFlightGuard`] acquired before
/// releasing `ctrl_op` so no post-fork `ACT_MAP_FD` enters `mm.native_maps` before `fork_native`,
/// and enforces `APPINE_NATIVE_MAX_PROCS` via `ProcReservation`.
/// When `init.fast_resume` is true, pre-populates `child_shm.hdr.{ids, id_valid, hdr_flags}`
/// before `ACT_FORK_PROC` so the child helper resumes guest execution immediately without an
/// extra `RPC_FORK_DONE ↔ ACT_RESUME` round-trip or child BKL re-acquisition.
pub(crate) fn execute_fork(
    proc: &Arc<NativeProc>,
    slot_idx: usize,
    init: ForkChildInit,
) -> Result<(Arc<NativeProc>, i32, ForkFlightGuard), Errno> {
    let reservation =
        ProcReservation::try_acquire_for_fork(proc.explicit_max_procs).ok_or(Errno::EAGAIN)?;
    let child_shm = ShmMapping::acquire()?;
    let (child_host_ctrl, child_guest_ctrl) = create_ctrl_socketpair()?;

    let inherited_flags = proc.shm.hdr().hdr_flags.load(Ordering::Acquire)
        & (HDR_FLAG_NO_LOCAL_SYSCALLS
            | HDR_FLAG_TIME_NS_OFFSETS
            | HDR_FLAG_KERNEL_FUTEX
            | HDR_FLAG_READ_IMPLIES_EXEC);
    let mut child_hdr_flags = inherited_flags;
    if init.mdwe {
        child_hdr_flags |= HDR_FLAG_MDWE;
    }
    if init.read_implies_exec {
        child_hdr_flags |= HDR_FLAG_READ_IMPLIES_EXEC;
    }
    if init.time_ns_offsets {
        child_hdr_flags |= HDR_FLAG_TIME_NS_OFFSETS;
    }
    let ids_valid = (child_hdr_flags & HDR_FLAG_NO_LOCAL_SYSCALLS) == 0;
    {
        let chdr = child_shm.hdr();
        if child_hdr_flags != 0 {
            chdr.hdr_flags.store(child_hdr_flags, Ordering::Release);
        }
        if init.fast_resume {
            child_shm.write_initial_ids(init.ids, ids_valid);
        }
    }

    let (child_host_pid, fork_unmap_seq, fork_guard) = {
        let mut ctrl = lock_unpoison(&proc.ctrl_op);
        if !wait_ctrl_drained(proc, ctrl.tx_seq) || !wait_all_deferred_maps_done(proc) {
            return Err(Errno::EAGAIN);
        }
        proc.has_forked.store(true, Ordering::Release);
        let guard = ForkFlightGuard::begin(Arc::clone(proc));
        send_ctrl_fds(
            ctrl.sock.as_raw_fd(),
            &[0u8],
            &[child_shm.fd.as_raw_fd(), child_guest_ctrl.as_raw_fd()],
        )?;
        ctrl.tx_seq = ctrl.tx_seq.wrapping_add(1);
        drop(child_guest_ctrl);

        let slot = proc.shm.slot(slot_idx);
        let fork_opts = if init.fast_resume {
            u64::from(FORK_OPT_FAST_RESUME)
        } else {
            0
        };
        slot.write_simple_reply(ACT_FORK_PROC, 0, fork_opts);
        wake_guest_slot(slot);

        // Wait for parent helper's RPC_FORK_DONE while holding `ctrl_op` so no concurrent thread
        // can interleave another SCM_RIGHTS message before the helper finishes `recv_ctrl`.
        // Use the synchronous fork spin budget so the host does not hit FUTEX_WAIT right before
        // `SYS_clone(SIGCHLD)` finishes (~55-120 us).
        #[cfg(target_arch = "aarch64")]
        let fork_spin = Some(host_spin_ticks_cached().2);
        #[cfg(not(target_arch = "aarch64"))]
        let fork_spin = None;
        if wait_slot_req_with_spin(proc, slot_idx, None, None, fork_spin) != WaitResult::Ready {
            return Err(Errno::EAGAIN);
        }
        let pid = slot.read_aux0() as i64;
        let fork_unmap_seq = slot.read_aux1() as u32;
        if pid > 0 {
            guard.publish_unmap_seq(fork_unmap_seq);
            (pid, fork_unmap_seq, Some(guard))
        } else {
            drop(guard);
            (pid, 0, None)
        }
    };
    let Some(fork_guard) = fork_guard else {
        let err = if child_host_pid < 0 {
            Errno((-child_host_pid) as i32)
        } else {
            Errno::EAGAIN
        };
        return Err(err);
    };
    wait_pre_fork_unmaps_committed(proc, fork_unmap_seq);
    let child_pidfd = {
        let raw =
            unsafe { libc::syscall(libc::SYS_pidfd_open, child_host_pid as libc::pid_t, 0u32) };
        (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw as RawFd) })
    };
    let child_proc = NativeProc::new_with_reservation(
        child_host_pid as i32,
        false,
        child_pidfd,
        child_shm,
        child_host_ctrl,
        proc.fast_svc,
        reservation,
    );
    if init.fast_resume {
        child_proc.mark_ids_prepopulated(!ids_valid);
    } else if !ids_valid {
        child_proc.disable_id_cache();
    }
    Ok((child_proc, child_host_pid as i32, fork_guard))
}

/// Synchronously spawns a `CLONE_VM` child host thread via `ACT_CLONE_THREAD` (with `aux3 = 1`
/// so the helper reports `RPC_VFORK_WAIT` carrying `child_host_tid` and waits in `rpc_exchange`).
/// Used by `do_clone` when `ptrace` will stop the parent in `PTRACE_EVENT_CLONE`/`VFORK` so the
/// child host thread is already running before the parent stops. Called outside the BKL.
#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_clone_thread_sync(
    proc: &Arc<NativeProc>,
    parent_slot: usize,
    parent_sync: &TaskSync,
    parent_event: &Event,
    child_slot: usize,
    stack: u64,
    tls: u64,
    flags: u64,
    child_vtid: i32,
) -> Result<i32, Errno> {
    let slot = proc.shm.slot(parent_slot);
    // aux3 = 2 requests sync RPC_VFORK_WAIT AND sets child pending_kick = 1 so the traced child
    // immediately traps via RPC_KICK before executing any guest instruction (initial SIGSTOP).
    slot.write_reply(
        ACT_CLONE_THREAD,
        child_vtid as u64,
        child_slot as u32,
        stack,
        tls,
        flags,
        2,
    );
    wake_guest_slot(slot);
    if wait_slot_req(proc, parent_slot, Some(parent_sync), Some(parent_event)) != WaitResult::Ready
    {
        return Err(Errno::EAGAIN);
    }
    let slot = proc.shm.slot(parent_slot);
    if slot.read_op() != RPC_VFORK_WAIT {
        return Err(Errno::EAGAIN);
    }
    let child_htid = slot.read_aux0() as i64;
    if child_htid > 0 {
        Ok(child_htid as i32)
    } else if child_htid < 0 {
        Err(Errno((-child_htid) as i32))
    } else {
        Err(Errno::EAGAIN)
    }
}

impl Drop for NativeThread {
    fn drop(&mut self) {
        self.reply_exit(false, 0, &[]);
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
            if prev == 0 && (s.native_kick_pending() || event.is_some_and(Event::is_signaled)) {
                kick_thread(proc.host_pid(), htid);
            }
        }
    }
    true
}

/// Timeout-budget counter read: omits pipeline-flushing `isb` since spin budgets are approximate.
#[cfg(target_arch = "aarch64")]
#[inline]
fn host_cntvct() -> u64 {
    let v: u64;
    unsafe {
        std::arch::asm!(
            "mrs {}, cntvct_el0",
            out(reg) v,
            options(nomem, nostack, preserves_flags),
        );
    }
    v
}

/// Cached `(st_40us, mt_5us, fork_200us)` CNTVCT spin budgets (computed once, zero division/RPC).
#[cfg(target_arch = "aarch64")]
#[inline]
fn host_spin_ticks_cached() -> (u64, u64, u64) {
    static TICKS: OnceLock<(u64, u64, u64)> = OnceLock::new();
    *TICKS.get_or_init(|| {
        let v: u64;
        unsafe {
            std::arch::asm!(
                "mrs {}, cntfrq_el0",
                out(reg) v,
                options(nomem, nostack, preserves_flags),
            );
        }
        let frq = if v == 0 { 19_200_000 } else { v };
        let calc = |us: u64| {
            let q = frq / 1_000_000;
            let r = frq % 1_000_000;
            q.saturating_mul(us)
                .saturating_add((r.saturating_mul(us)) / 1_000_000)
                .max(16)
        };
        (calc(40), calc(5), calc(200))
    })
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
fn poll_slot_fast(
    proc: &NativeProc,
    slot: SlotRef<'_>,
    sync: Option<&TaskSync>,
    event: Option<&Event>,
    known_host_tid: &mut bool,
) -> Option<WaitResult> {
    if *known_host_tid {
        if slot.state().load(Ordering::Acquire) == SLOT_REQ_READY {
            return Some(slot_ready_result(slot));
        }
        return None;
    }
    if !refresh_slot_host_tid(proc, slot, sync, event) {
        return Some(WaitResult::Aborted);
    }
    if sync.is_some_and(|s| s.native_ids().1 > 0) {
        *known_host_tid = true;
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
    if proc.reaped.load(Ordering::Acquire) {
        return true;
    }
    if let Some(ref pfd) = proc.pidfd {
        if pidfd_is_exited(pfd) {
            proc.reaped.store(true, Ordering::Release);
            return true;
        }
        return false;
    }
    if unsafe { libc::kill(proc.host_pid, 0) } != 0 {
        if last_errno(0) == Errno::ESRCH {
            proc.reaped.store(true, Ordering::Release);
        }
        return true;
    }
    false
}

/// Adaptive time-bounded short-spin-then-futex wait for the helper thread to post `SLOT_REQ_READY`.
#[inline]
fn wait_slot_req(
    proc: &NativeProc,
    slot_idx: usize,
    sync: Option<&TaskSync>,
    event: Option<&Event>,
) -> WaitResult {
    wait_slot_req_with_spin(proc, slot_idx, sync, event, None)
}

fn wait_slot_req_with_spin(
    proc: &NativeProc,
    slot_idx: usize,
    sync: Option<&TaskSync>,
    event: Option<&Event>,
    override_spin_ticks: Option<u64>,
) -> WaitResult {
    const IDLE_POLL_MIN_MS: u64 = 200;
    const IDLE_POLL_MAX_MS: u64 = 2_000;
    let slot = proc.shm.slot(slot_idx);
    let mut known_host_tid = sync.is_some_and(|s| s.native_ids().1 > 0);
    #[cfg(target_arch = "aarch64")]
    let (st_ticks, mt_ticks, _) = host_spin_ticks_cached();
    #[cfg(target_arch = "aarch64")]
    let mut spin_ticks = override_spin_ticks.unwrap_or(if proc.is_multithreaded() {
        mt_ticks
    } else {
        st_ticks
    });
    #[cfg(not(target_arch = "aarch64"))]
    let _ = override_spin_ticks;
    #[cfg(not(target_arch = "aarch64"))]
    let mut do_spin = true;
    let mut idle_wait_ms = IDLE_POLL_MIN_MS;
    loop {
        if let Some(res) = poll_slot_fast(proc, slot, sync, event, &mut known_host_tid) {
            return res;
        }
        #[cfg(target_arch = "aarch64")]
        if spin_ticks > 0 {
            // Short initial burst avoids reading cntvct_el0 on fast RPCs (<500 ns).
            for _ in 0..32 {
                if let Some(res) = poll_slot_fast(proc, slot, sync, event, &mut known_host_tid) {
                    return res;
                }
                std::hint::spin_loop();
            }
            let deadline = host_cntvct().wrapping_add(spin_ticks);
            loop {
                for _ in 0..16 {
                    if let Some(res) = poll_slot_fast(proc, slot, sync, event, &mut known_host_tid)
                    {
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
        if do_spin {
            for _ in 0..2000 {
                if let Some(res) = poll_slot_fast(proc, slot, sync, event, &mut known_host_tid) {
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
        if sync.is_some_and(|s| s.native_ids().1 > 0) {
            known_host_tid = true;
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
        // Use a short 2 ms timeout until a newly cloned thread publishes `slot.host_tid` or while
        // an async kick is pending (covering the brief post-check epilogue window before returning
        // to guest PC < 256 GiB), then exponentially back off 200 ms -> 2 s so idle sleeping helper
        // threads avoid steady-state timer wakeups while unexpected helper death still cannot hang.
        let need_fast_poll = sync.is_some_and(|s| s.native_ids().1 == 0 || s.native_kick_pending());
        let ts = if need_fast_poll {
            libc::timespec {
                tv_sec: 0,
                tv_nsec: 2_000_000,
            }
        } else {
            libc::timespec {
                tv_sec: (idle_wait_ms / 1_000) as libc::time_t,
                tv_nsec: ((idle_wait_ms % 1_000) * 1_000_000) as libc::c_long,
            }
        };
        let futex_rc = unsafe {
            libc::syscall(
                libc::SYS_futex,
                slot.state() as *const AtomicU32,
                libc::FUTEX_WAIT,
                cur,
                &ts as *const libc::timespec,
                std::ptr::null::<u32>(),
                0u32,
            )
        };
        let timed_out = futex_rc == -1
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ETIMEDOUT);
        slot.host_wait().store(0, Ordering::Relaxed);
        if let Some(s) = sync
            && s.native_kick_pending()
            && slot.state().load(Ordering::Acquire) != SLOT_REQ_READY
        {
            let (pid, tid) = s.native_ids();
            if pid > 0 && tid > 0 {
                kick_thread(pid, tid);
            }
        }
        if timed_out && !need_fast_poll {
            // Skip busy-spinning on idle safety-poll timeouts and back off up to 2 s.
            #[cfg(target_arch = "aarch64")]
            {
                spin_ticks = 0;
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                do_spin = false;
            }
            idle_wait_ms = (idle_wait_ms.saturating_mul(2)).min(IDLE_POLL_MAX_MS);
        } else {
            #[cfg(target_arch = "aarch64")]
            {
                spin_ticks = mt_ticks;
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                do_spin = true;
            }
            idle_wait_ms = IDLE_POLL_MIN_MS;
        }
    }
}

// ---- Persistent process-lifetime helper-spawner thread & pre-forked Zygote ----

struct SpawnReq {
    helper: HelperLaunch,
    shm_raw: Option<RawFd>,
    gctrl_raw: RawFd,
    zygote: bool,
    reply: mpsc::SyncSender<Result<i32, Errno>>,
}

/// Lazily starts a persistent process-lifetime OS thread that performs `fork()` + `execve()` for
/// both direct helper spawns and `--zygote` startup, ensuring `PR_SET_PDEATHSIG(SIGKILL)` binds
/// to a host thread that lives for the lifetime of the Appine process rather than a transient
/// caller or worker-pool thread.
fn spawn_via_persistent_thread(
    helper: &HelperLaunch,
    shm_raw: Option<RawFd>,
    gctrl_raw: RawFd,
    zygote: bool,
) -> Result<i32, Errno> {
    static SPAWNER: OnceLock<Mutex<mpsc::Sender<SpawnReq>>> = OnceLock::new();
    let tx_lock = SPAWNER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<SpawnReq>();
        std::thread::Builder::new()
            .name("native-spawner".into())
            .spawn(move || {
                while let Ok(req) = rx.recv() {
                    let res =
                        fork_and_exec_helper(&req.helper, req.shm_raw, req.gctrl_raw, req.zygote);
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
        zygote,
        reply: reply_tx,
    };
    lock_unpoison(tx_lock)
        .send(req)
        .map_err(|_| Errno::EAGAIN)?;
    reply_rx.recv().map_err(|_| Errno::EAGAIN)?
}

fn build_helper_exec_args(
    helper: &HelperLaunch,
    zygote: bool,
) -> (*const libc::c_char, [*const libc::c_char; 4]) {
    let arg_zygote = c"--zygote".as_ptr();
    match helper {
        HelperLaunch::Direct { exe } => {
            let argv = if zygote {
                [exe.as_ptr(), arg_zygote, std::ptr::null(), std::ptr::null()]
            } else {
                [
                    exe.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                ]
            };
            (exe.as_ptr(), argv)
        }
        HelperLaunch::AndroidLinker { linker, target } => {
            let argv = if zygote {
                [
                    linker.as_ptr(),
                    target.as_ptr(),
                    arg_zygote,
                    std::ptr::null(),
                ]
            } else {
                [
                    linker.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                ]
            };
            (linker.as_ptr(), argv)
        }
    }
}

/// Async-signal-safe helper used in the post-`fork()` child before `execve`: installs `src` onto
/// `dst` with `FD_CLOEXEC` cleared, exiting with code 126 on `dup2` failure.
unsafe fn dup_or_clear_cloexec(src: RawFd, dst: RawFd) {
    if src != dst {
        if unsafe { libc::dup2(src, dst) } < 0 {
            unsafe { libc::_exit(126) };
        }
    } else {
        unsafe { libc::fcntl(dst, libc::F_SETFD, 0) };
    }
}

fn fork_and_exec_helper(
    helper: &HelperLaunch,
    shm_raw: Option<RawFd>,
    gctrl_raw: RawFd,
    zygote: bool,
) -> Result<i32, Errno> {
    let (exec_prog, argv) = build_helper_exec_args(helper, zygote);
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];

    // Query parent PID and RLIMIT_NOFILE before fork() so the child path stays async-signal-safe.
    let parent_pid = unsafe { libc::getpid() };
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
            if libc::getppid() != parent_pid {
                libc::_exit(126);
            }
        }
        let mut c_fd = gctrl_raw;
        if let Some(shm_fd) = shm_raw {
            if c_fd == NATIVE_FD_SHM {
                // Pick any unused FD >= 5 so we never collide with `shm_fd`.
                c_fd = unsafe { libc::fcntl(gctrl_raw, libc::F_DUPFD, 5) };
                if c_fd < 0 {
                    unsafe { libc::_exit(126) };
                }
            }
            unsafe { dup_or_clear_cloexec(shm_fd, NATIVE_FD_SHM) };
        }
        unsafe { dup_or_clear_cloexec(c_fd, NATIVE_FD_CTRL) };
        if shm_raw.is_none() {
            // Zygote mode inherits only NATIVE_FD_CTRL (4) and keeps NATIVE_FD_SHM (3) closed.
            unsafe { libc::close(NATIVE_FD_SHM) };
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZygoteSpawnErr {
    /// Zygote remained healthy and replied with a fork error (or local send failed before
    /// queuing fds): do NOT kill the Zygote, and the caller's `(shm, ctrl)` fds were not queued.
    ForkFailed(Errno),
    /// Live established Zygote timed out after `send_ctrl_fds` already queued `(shm, ctrl)` on
    /// the socket: leave Zygote unkilled (preserving existing children's `PR_SET_PDEATHSIG`),
    /// latch `wedged`, and tell the caller to drop the old `(shm, ctrl)` and allocate a fresh pair
    /// before falling back so a late Zygote unblock cannot race on the new helper's SHM/socket.
    TimedOutAfterSend,
    /// Zygote socket closed, timed out on fresh start, or broke: Zygote is dead and may be
    /// replaced.
    TransportDead(Errno),
}

fn pidfd_kill(fd: RawFd) {
    unsafe {
        libc::syscall(libc::SYS_pidfd_send_signal, fd, libc::SIGKILL, 0usize, 0u32);
    }
}

/// Pre-forked direct-handoff warm-spare helper returned by `ZYGOTE_CMD_FORK_SPARE`.
/// `ctrl_sock` connects directly to the spare child's `NATIVE_FD_CTRL` (fd 4) so the host boots
/// it with 1 single `BOOT_CMD_ATTACH_SHM + BootBatch` round-trip and zero `--zygote` wakeup on
/// the `execve` critical path.
struct WarmSpare {
    pid: i32,
    pidfd: Option<OwnedFd>,
    ctrl_sock: Option<OwnedFd>,
    armed: bool,
}

impl WarmSpare {
    fn new(pid: i32, pidfd: Option<OwnedFd>, ctrl_sock: OwnedFd) -> Self {
        Self {
            pid,
            pidfd,
            ctrl_sock: Some(ctrl_sock),
            armed: true,
        }
    }

    fn ctrl_fd(&self) -> RawFd {
        self.ctrl_sock
            .as_ref()
            .expect("WarmSpare ctrl_sock present while live")
            .as_raw_fd()
    }

    fn is_exited(&self) -> bool {
        self.pidfd.as_ref().is_some_and(pidfd_is_exited)
    }

    fn into_parts(mut self) -> (i32, Option<OwnedFd>, OwnedFd) {
        self.armed = false;
        let pid = self.pid;
        let pidfd = self.pidfd.take();
        let ctrl_sock = self
            .ctrl_sock
            .take()
            .expect("WarmSpare ctrl_sock present on consume");
        (pid, pidfd, ctrl_sock)
    }

    /// Synchronously kills and waits for `SA_NOCLDWAIT` reaping via `pidfd` (called OFF-BKL).
    fn kill_and_reap_sync(mut self) {
        self.armed = false;
        drop(self.ctrl_sock.take());
        if let Some(pfd) = self.pidfd.take() {
            pidfd_kill(pfd.as_raw_fd());
            let mut p = libc::pollfd {
                fd: pfd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            for _ in 0..8 {
                let r = unsafe { libc::poll(&mut p, 1, 50) };
                if r < 0 && last_errno(0) == Errno::EINTR {
                    continue;
                }
                break;
            }
            drop(pfd);
        }
    }
}

impl Drop for WarmSpare {
    fn drop(&mut self) {
        if self.armed {
            drop(self.ctrl_sock.take());
            if let Some(pfd) = self.pidfd.take() {
                // Non-blocking race-free SIGKILL via pidfd (safe even under the BKL).
                pidfd_kill(pfd.as_raw_fd());
                drop(pfd);
            }
        }
    }
}

struct ZygoteClient {
    helper: HelperLaunch,
    pid: i32,
    sock: OwnedFd,
    reaped: AtomicBool,
    /// Set once an established live Zygote exhausts its recv retry cap: leaves the Zygote
    /// unkilled (preserving existing children's `PR_SET_PDEATHSIG`) while bypassing `self.sock`
    /// so future spawns fall back directly without stalling or desynchronizing the stream.
    wedged: AtomicBool,
    /// True while a pipelined `ZYGOTE_CMD_FORK_SPARE` reply (`ZygoteResp` + `[ctrl_sock, pidfd]`)
    /// is in-flight or queued in `self.sock`'s receive buffer. Must be drained before sending any
    /// synchronous request on `self.sock`.
    spare_pending: AtomicBool,
    /// Template `BootHello` returned by `ZYGOTE_CMD_PREMAP_VDSO` once static pages (`[vvar]`,
    /// `[vdso]`, `SIGRET_STUB_VA`, slot 0 altstack, and signal handlers) are pre-mapped in the
    /// Zygote. When `Some`, spawned children skip per-exec `BootHello` and `[vvar]`/`[vdso]` IPC.
    premap_hello: Option<BootHello>,
}

impl ZygoteClient {
    #[cfg(test)]
    fn from_parts(helper: HelperLaunch, pid: i32, sock: OwnedFd) -> Self {
        Self {
            helper,
            pid,
            sock,
            reaped: AtomicBool::new(false),
            wedged: AtomicBool::new(false),
            spare_pending: AtomicBool::new(false),
            premap_hello: None,
        }
    }

    fn set_socket_timeouts(sock: RawFd) {
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }

    fn start(helper: &HelperLaunch) -> Result<Self, Errno> {
        let (host_sock, z_sock) = create_ctrl_socketpair()?;
        Self::set_socket_timeouts(host_sock.as_raw_fd());
        let pid = spawn_via_persistent_thread(helper, None, z_sock.as_raw_fd(), true)?;
        drop(z_sock);
        ZYGOTE_HOST_PID.store(pid, Ordering::Release);
        Ok(Self {
            helper: helper.clone(),
            pid,
            sock: host_sock,
            reaped: AtomicBool::new(false),
            wedged: AtomicBool::new(false),
            spare_pending: AtomicBool::new(false),
            premap_hello: None,
        })
    }

    /// Sends `ZYGOTE_CMD_PREMAP_VDSO` once on a freshly started `--zygote` so `[vvar]` and guest
    /// `[vdso]` are mapped into the Zygote and inherited copy-on-write by every forked child,
    /// returning the template `BootHello` (real host HWCAP/vDSO/helper_base).
    fn premap_vdso(&mut self, host_page: u64) -> Result<BootHello, ZygoteSpawnErr> {
        if let Some(hello) = self.premap_hello {
            return Ok(hello);
        }
        let layout = guest_vdso_layout(host_page, true)
            .map_err(|_| ZygoteSpawnErr::TransportDead(Errno::ENOMEM))?;
        let req = ZygotePremapReq {
            magic: ZYGOTE_MAGIC,
            cmd: ZYGOTE_CMD_PREMAP_VDSO,
            vvar_base: layout.vvar_base,
            vvar_len: layout.vvar_len,
            vdso_base: layout.vdso_base,
            vdso_len: layout.vdso_len,
            vdso_filesz: layout.vdso_filesz,
            vdso_clock_offs: layout.clock_offs,
            vdso_flags: if layout.patched {
                ZYGOTE_PREMAP_FLAG_VDSO_PATCHED
            } else {
                0
            },
        };
        send_ctrl_fds(
            self.sock.as_raw_fd(),
            as_wire_bytes(&req),
            &[layout.vdso_fd],
        )
        .map_err(ZygoteSpawnErr::TransportDead)?;
        let mut resp = ZygotePremapResp::default();
        recv_ctrl_exact(self.sock.as_raw_fd(), as_wire_bytes_mut(&mut resp))
            .map_err(ZygoteSpawnErr::TransportDead)?;
        if resp.err != 0 {
            return Err(ZygoteSpawnErr::TransportDead(Errno(resp.err)));
        }
        validate_boot_hello(&resp.hello)
            .map_err(|_| ZygoteSpawnErr::TransportDead(Errno::EINVAL))?;
        if resp.memfd_exec_blocked != 0 {
            latch_host_memfd_exec_blocked();
        }
        self.premap_hello = Some(resp.hello);
        Ok(resp.hello)
    }

    /// Starts a fresh `--zygote` process, completes its one-time `ZYGOTE_CMD_PREMAP_VDSO`
    /// handshake, and (when `want_spare` is true) asynchronously kicks the first background
    /// `ZYGOTE_CMD_FORK_SPARE` without waiting for it.
    fn start_prewarmed(
        helper: &HelperLaunch,
        host_page: u64,
        want_spare: bool,
    ) -> Option<(Self, BootHello)> {
        let mut client = Self::start(helper).ok()?;
        match client.premap_vdso(host_page) {
            Ok(hello) => {
                if want_spare && client.request_spare_async() {
                    ZYGOTE_SPARE_ACTIVE.store(true, Ordering::Release);
                }
                Some((client, hello))
            }
            Err(_) => {
                drop(client);
                None
            }
        }
    }

    /// Reaps `self.pid` with `WNOHANG` if it has exited, retrying on `EINTR`.
    /// Returns `true` only when `self.pid` is confirmed exited/reaped (`wr == self.pid` or
    /// `ECHILD`), recording `reaped = true` so `Drop` never signals a reused PID.
    fn poll_reaped(&self) -> bool {
        if self.reaped.load(Ordering::Acquire) {
            return true;
        }
        let mut st: libc::c_int = 0;
        let wr = loop {
            let r = unsafe { libc::waitpid(self.pid, &mut st, libc::WNOHANG) };
            if r < 0 && last_errno(0) == Errno::EINTR {
                continue;
            }
            break r;
        };
        if wr == self.pid || (wr < 0 && last_errno(0) == Errno::ECHILD) {
            self.reaped.store(true, Ordering::Release);
            let _ =
                ZYGOTE_HOST_PID.compare_exchange(self.pid, 0, Ordering::AcqRel, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Enqueues an 8-byte `ZYGOTE_CMD_FORK_SPARE` request non-blocking (`MSG_DONTWAIT`) so
    /// `--zygote` forks 1 warm spare in the background while the host runs the current guest.
    fn request_spare_async(&self) -> bool {
        if self.wedged.load(Ordering::Acquire) || self.spare_pending.load(Ordering::Acquire) {
            return false;
        }
        let req = ZygoteReq {
            magic: ZYGOTE_MAGIC,
            cmd: ZYGOTE_CMD_FORK_SPARE,
        };
        if send_ctrl_fds_flags(
            self.sock.as_raw_fd(),
            as_wire_bytes(&req),
            &[],
            libc::MSG_DONTWAIT,
        )
        .is_ok()
        {
            self.spare_pending.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    /// Receives the pending `ZYGOTE_CMD_FORK_SPARE` reply (`ZygoteResp` + `[ctrl_sock, pidfd]`).
    /// When the spare already finished forking in the background (the common case), returns
    /// immediately from the kernel socket buffer with zero `--zygote` wakeup.
    fn take_pending_spare_blocking(&self) -> Result<Option<WarmSpare>, ZygoteSpawnErr> {
        if self.wedged.load(Ordering::Acquire) {
            if self.poll_reaped() {
                return Err(ZygoteSpawnErr::TransportDead(Errno::EPIPE));
            }
            return Err(ZygoteSpawnErr::ForkFailed(Errno::ETIMEDOUT));
        }
        if !self.spare_pending.load(Ordering::Acquire) {
            return Ok(None);
        }
        const MAX_ESTABLISHED_RECV_RETRIES: u32 = 3;
        let mut eagain_retries = 0u32;
        let mut resp = ZygoteResp::default();
        let (ctrl_fd, pidfd) = loop {
            match recv_ctrl_exact_with_fds_flags(
                self.sock.as_raw_fd(),
                as_wire_bytes_mut(&mut resp),
                0,
            ) {
                Ok(fds) => break fds,
                Err(Errno::EAGAIN) => {
                    if self.poll_reaped() {
                        self.spare_pending.store(false, Ordering::Release);
                        return Err(ZygoteSpawnErr::TransportDead(Errno::EPIPE));
                    }
                    if eagain_retries >= MAX_ESTABLISHED_RECV_RETRIES {
                        self.wedged.store(true, Ordering::Release);
                        self.spare_pending.store(false, Ordering::Release);
                        return Err(ZygoteSpawnErr::TimedOutAfterSend);
                    }
                    eagain_retries += 1;
                }
                Err(err) => {
                    self.spare_pending.store(false, Ordering::Release);
                    return Err(ZygoteSpawnErr::TransportDead(err));
                }
            }
        };
        self.spare_pending.store(false, Ordering::Release);
        if resp.child_pid > 0 {
            let Some(ctrl_sock) = ctrl_fd else {
                return Err(ZygoteSpawnErr::TransportDead(Errno::EIO));
            };
            Ok(Some(WarmSpare::new(resp.child_pid, pidfd, ctrl_sock)))
        } else {
            Ok(None)
        }
    }

    /// Non-blocking attempt to pop an already-arrived `WarmSpare` reply from `self.sock`
    /// (`MSG_DONTWAIT`, BKL-safe for `oom::reclaim_dbt_memory`).
    fn try_take_pending_spare_nowait(&self) -> Result<Option<WarmSpare>, Errno> {
        if self.wedged.load(Ordering::Acquire) || !self.spare_pending.load(Ordering::Acquire) {
            return Ok(None);
        }
        let mut resp = ZygoteResp::default();
        match recv_ctrl_exact_with_fds_flags(
            self.sock.as_raw_fd(),
            as_wire_bytes_mut(&mut resp),
            libc::MSG_DONTWAIT,
        ) {
            Ok((ctrl_fd, pidfd)) => {
                self.spare_pending.store(false, Ordering::Release);
                if resp.child_pid > 0
                    && let Some(ctrl_sock) = ctrl_fd
                {
                    Ok(Some(WarmSpare::new(resp.child_pid, pidfd, ctrl_sock)))
                } else {
                    Ok(None)
                }
            }
            Err(Errno::EAGAIN) => Err(Errno::EAGAIN),
            Err(e) => Err(e),
        }
    }

    fn spawn(
        &self,
        shm_fd: RawFd,
        ctrl_fd: RawFd,
        started_fresh: bool,
    ) -> Result<(i32, Option<OwnedFd>), ZygoteSpawnErr> {
        if self.wedged.load(Ordering::Acquire) {
            if self.poll_reaped() {
                return Err(ZygoteSpawnErr::TransportDead(Errno::EPIPE));
            }
            return Err(ZygoteSpawnErr::ForkFailed(Errno::ETIMEDOUT));
        }
        // Keep the SOCK_SEQPACKET stream synchronized if a prior spare reply is still queued.
        if self.spare_pending.load(Ordering::Acquire)
            && let Some(spare) = self.take_pending_spare_blocking()?
        {
            spare.kill_and_reap_sync();
        }
        let req = ZygoteReq {
            magic: ZYGOTE_MAGIC,
            cmd: ZYGOTE_CMD_SPAWN,
        };
        if let Err(err) = send_ctrl_fds(
            self.sock.as_raw_fd(),
            as_wire_bytes(&req),
            &[shm_fd, ctrl_fd],
        ) {
            if matches!(
                err,
                Errno::EPIPE | Errno::ECONNRESET | Errno::ENOTCONN | Errno::EIO
            ) {
                return Err(ZygoteSpawnErr::TransportDead(err));
            }
            return Err(ZygoteSpawnErr::ForkFailed(err));
        }
        const MAX_ESTABLISHED_RECV_RETRIES: u32 = 3;
        let mut eagain_retries = 0u32;
        let mut resp = ZygoteResp::default();
        let pidfd = loop {
            match recv_ctrl_exact_with_optional_fd(
                self.sock.as_raw_fd(),
                as_wire_bytes_mut(&mut resp),
            ) {
                Ok(fd) => break fd,
                Err(Errno::EAGAIN) if !started_fresh => {
                    // Do not kill an established Zygote (which may own live native helpers via
                    // PR_SET_PDEATHSIG) on a 2 s recv timeout under CPU/cgroup contention while
                    // the Zygote process itself is still alive. Cap retries (4 × 2 s = 8 s max)
                    // so a wedged Zygote cannot stall `ZYGOTE_SPAWNER` for long.
                    if self.poll_reaped() {
                        return Err(ZygoteSpawnErr::TransportDead(Errno::EPIPE));
                    }
                    if eagain_retries >= MAX_ESTABLISHED_RECV_RETRIES {
                        self.wedged.store(true, Ordering::Release);
                        return Err(ZygoteSpawnErr::TimedOutAfterSend);
                    }
                    eagain_retries += 1;
                    continue;
                }
                Err(err) => return Err(ZygoteSpawnErr::TransportDead(err)),
            }
        };
        if resp.child_pid > 0 {
            Ok((resp.child_pid, pidfd))
        } else {
            Err(ZygoteSpawnErr::ForkFailed(Errno(if resp.err > 0 {
                resp.err
            } else {
                libc::EAGAIN
            })))
        }
    }
}

impl Drop for ZygoteClient {
    fn drop(&mut self) {
        ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
        ZYGOTE_DEFER_DROP_SPARE.store(false, Ordering::Release);
        let _ = ZYGOTE_HOST_PID.compare_exchange(self.pid, 0, Ordering::AcqRel, Ordering::Relaxed);
        if self.pid > 0 && !self.reaped.swap(true, Ordering::AcqRel) {
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
            }
            let mut st: libc::c_int = 0;
            loop {
                let r = unsafe { libc::waitpid(self.pid, &mut st, 0) };
                if r < 0 && last_errno(0) == Errno::EINTR {
                    continue;
                }
                break;
            }
        }
    }
}

static ZYGOTE_SPAWNER: Mutex<Option<ZygoteClient>> = Mutex::new(None);
/// Lock-free mirror of the active `--zygote` spawner PID for OOM accounting under the BKL
/// (never locks `ZYGOTE_SPAWNER`, which can be held across 2 s spawn RPCs).
static ZYGOTE_HOST_PID: AtomicI32 = AtomicI32::new(0);
/// Best-effort lock-free indicator that `--zygote` currently has a pending or ready 1-slot warm
/// spare, letting `Machine::trim_memory`, `Machine::kill_all`, `oom::reclaim_dbt_memory`, and
/// `try_take_zygote_warm_spare` short-circuit in O(1) when no spare exists.
static ZYGOTE_SPARE_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Set by BKL-side `drop_zygote_spare_nonblocking` when `ZYGOTE_SPAWNER` is busy or the spare
/// reply has not arrived yet so the next `ZYGOTE_SPAWNER` holder suppresses refill.
static ZYGOTE_DEFER_DROP_SPARE: AtomicBool = AtomicBool::new(false);
/// Cached `(HelperLaunch, BootHello)` from the active prewarmed `--zygote` so parallel spawns can
/// build initial stacks and enqueue pipelined `BootBatch` datagrams without serializing on
/// `ZYGOTE_SPAWNER`.
static ZYGOTE_PREMAP_CACHE: Mutex<Option<(HelperLaunch, BootHello)>> = Mutex::new(None);

fn cache_zygote_premap_hello(helper: &HelperLaunch, hello: BootHello) {
    *lock_unpoison(&ZYGOTE_PREMAP_CACHE) = Some((helper.clone(), hello));
}

fn clear_zygote_premap_cache() {
    *lock_unpoison(&ZYGOTE_PREMAP_CACHE) = None;
}

fn handle_zygote_spare_err(guard: &mut Option<ZygoteClient>, err: ZygoteSpawnErr) {
    ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
    match err {
        ZygoteSpawnErr::TimedOutAfterSend => {
            clear_zygote_premap_cache();
        }
        ZygoteSpawnErr::TransportDead(_) => {
            clear_zygote_premap_cache();
            *guard = None;
        }
        ZygoteSpawnErr::ForkFailed(_) => {
            if guard
                .as_ref()
                .is_some_and(|c| c.wedged.load(Ordering::Acquire))
            {
                clear_zygote_premap_cache();
            }
        }
    }
}

/// Synchronously drains and reaps any idle `--zygote` warm-spare process (called OFF-BKL from
/// `Machine::trim_memory` and `Machine::kill_all`).
pub(crate) fn drop_zygote_spare() {
    if !ZYGOTE_SPARE_ACTIVE.load(Ordering::Acquire)
        && !ZYGOTE_DEFER_DROP_SPARE.load(Ordering::Acquire)
    {
        return;
    }
    let mut guard = lock_unpoison(&ZYGOTE_SPAWNER);
    ZYGOTE_DEFER_DROP_SPARE.store(false, Ordering::Release);
    let Some(client) = guard.as_ref() else {
        ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
        return;
    };
    if client.wedged.load(Ordering::Acquire) || !client.spare_pending.load(Ordering::Acquire) {
        ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
        return;
    }
    match client.take_pending_spare_blocking() {
        Ok(Some(spare)) => {
            ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
            drop(guard);
            spare.kill_and_reap_sync();
        }
        Ok(None) => {
            ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
        }
        Err(err) => handle_zygote_spare_err(&mut guard, err),
    }
}

/// Non-blocking, BKL-safe teardown of any idle `--zygote` warm-spare process (called from
/// `oom::reclaim_dbt_memory`). Never blocks on `ZYGOTE_SPAWNER` or waits on `poll`.
pub(crate) fn drop_zygote_spare_nonblocking() {
    if !ZYGOTE_SPARE_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let guard = match ZYGOTE_SPAWNER.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            ZYGOTE_DEFER_DROP_SPARE.store(true, Ordering::Release);
            return;
        }
    };
    let spare = match guard.as_ref() {
        Some(client)
            if !client.wedged.load(Ordering::Acquire)
                && client.spare_pending.load(Ordering::Acquire) =>
        {
            match client.try_take_pending_spare_nowait() {
                Ok(sp) => {
                    ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
                    ZYGOTE_DEFER_DROP_SPARE.store(false, Ordering::Release);
                    sp
                }
                Err(_) => {
                    ZYGOTE_DEFER_DROP_SPARE.store(true, Ordering::Release);
                    None
                }
            }
        }
        _ => {
            ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
            None
        }
    };
    drop(guard);
    // `WarmSpare::drop` closes `ctrl_sock` and issues non-blocking `pidfd_send_signal(SIGKILL)`.
    drop(spare);
}

/// Pops a pre-forked direct-handoff `WarmSpare` from the active `--zygote` when one is pending
/// (refilling the next `ZYGOTE_CMD_FORK_SPARE` asynchronously right before releasing the lock).
fn try_take_zygote_warm_spare(helper: &HelperLaunch, want_spare: bool) -> Option<WarmSpare> {
    if !ZYGOTE_SPARE_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    let mut guard = lock_unpoison(&ZYGOTE_SPAWNER);
    let client = guard.as_ref()?;
    if client.helper != *helper || client.wedged.load(Ordering::Acquire) {
        return None;
    }
    if !client.spare_pending.load(Ordering::Acquire) {
        ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
        return None;
    }
    match client.take_pending_spare_blocking() {
        Ok(Some(spare)) => {
            if spare.is_exited() {
                ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
                drop(guard);
                drop(spare);
                return None;
            }
            let deferred_drop = ZYGOTE_DEFER_DROP_SPARE.swap(false, Ordering::AcqRel);
            if want_spare && !deferred_drop && client.request_spare_async() {
                ZYGOTE_SPARE_ACTIVE.store(true, Ordering::Release);
            } else {
                ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
            }
            Some(spare)
        }
        Ok(None) => {
            ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
            None
        }
        Err(err) => {
            handle_zygote_spare_err(&mut guard, err);
            None
        }
    }
}

/// Returns the template `BootHello` for a prewarmed `--zygote` matching `helper`, starting and
/// pre-mapping `--zygote` on cold first use so even the first spawn can pipeline `BootBatch`.
/// Warm hits read `ZYGOTE_PREMAP_CACHE` without acquiring `ZYGOTE_SPAWNER`.
fn ensure_zygote_premap_hello(
    helper: &HelperLaunch,
    host_page: u64,
    want_spare: bool,
) -> Option<BootHello> {
    {
        let cache = lock_unpoison(&ZYGOTE_PREMAP_CACHE);
        if let Some((cached_helper, hello)) = cache.as_ref()
            && *cached_helper == *helper
        {
            return Some(*hello);
        }
    }
    let mut guard = lock_unpoison(&ZYGOTE_SPAWNER);
    if let Some(client) = guard.as_ref() {
        if client.helper == *helper
            && !client.wedged.load(Ordering::Acquire)
            && let Some(hello) = client.premap_hello
        {
            cache_zygote_premap_hello(helper, hello);
            return Some(hello);
        }
        return None;
    }
    let (client, hello) = ZygoteClient::start_prewarmed(helper, host_page, want_spare)?;
    *guard = Some(client);
    cache_zygote_premap_hello(helper, hello);
    Some(hello)
}

/// Returns the active `--zygote` helper host PID without acquiring `ZYGOTE_SPAWNER`.
pub(crate) fn zygote_host_pid() -> Option<i32> {
    let pid = ZYGOTE_HOST_PID.load(Ordering::Acquire);
    (pid > 0).then_some(pid)
}

struct HelperChannels {
    shm: ShmMapping,
    host_ctrl: OwnedFd,
    guest_ctrl: OwnedFd,
}

fn alloc_helper_channels() -> Result<HelperChannels, Errno> {
    let shm = ShmMapping::acquire()?;
    let (host_ctrl, guest_ctrl) = create_ctrl_socketpair()?;
    Ok(HelperChannels {
        shm,
        host_ctrl,
        guest_ctrl,
    })
}

struct SpawnedHelper {
    host_pid: i32,
    direct_child: bool,
    pidfd: Option<OwnedFd>,
    shm: ShmMapping,
    host_ctrl: OwnedFd,
    zygote_hello: Option<BootHello>,
    pipelined_sent: bool,
}

/// Spawns a fresh helper process via the pre-forked single-threaded `--zygote` spawner (falling
/// back to direct `fork+execve` on the persistent `"native-spawner"` thread if disabled,
/// mismatched with an active zygote's launch spec, or unavailable).
/// When `pipelined` is true, `channels.host_ctrl` already holds a pre-enqueued `BootBatch`
/// targeting a prewarmed `--zygote` child; any retry or direct-spawn fallback discards `channels`
/// and allocates a fresh set so no stale datagram or late Zygote child can race.
fn spawn_helper_process(
    helper: &HelperLaunch,
    use_zygote: bool,
    want_spare: bool,
    host_page: u64,
    mut channels: HelperChannels,
    mut pipelined: bool,
) -> Result<SpawnedHelper, Errno> {
    let mut need_fresh_pair = false;

    if use_zygote {
        let mut guard = lock_unpoison(&ZYGOTE_SPAWNER);
        // Do not kill an active Zygote owned by another launch target; fall back directly.
        if guard.as_ref().is_none_or(|c| c.helper == *helper) {
            for _attempt in 0..2 {
                let mut started_fresh = false;
                if guard.is_none() {
                    if let Some((client, hello)) =
                        ZygoteClient::start_prewarmed(helper, host_page, false)
                    {
                        cache_zygote_premap_hello(helper, hello);
                        *guard = Some(client);
                        started_fresh = true;
                    } else {
                        clear_zygote_premap_cache();
                        break;
                    }
                }
                if let Some(client) = guard.as_ref() {
                    match client.spawn(
                        channels.shm.fd.as_raw_fd(),
                        channels.guest_ctrl.as_raw_fd(),
                        started_fresh,
                    ) {
                        Ok((child_pid, pidfd)) => {
                            let deferred_drop =
                                ZYGOTE_DEFER_DROP_SPARE.swap(false, Ordering::AcqRel);
                            if want_spare && !deferred_drop && client.request_spare_async() {
                                ZYGOTE_SPARE_ACTIVE.store(true, Ordering::Release);
                            } else {
                                ZYGOTE_SPARE_ACTIVE.store(false, Ordering::Release);
                            }
                            drop(channels.guest_ctrl);
                            let zygote_hello = client.premap_hello.map(|mut h| {
                                h.host_pid = child_pid;
                                h.host_tid = child_pid;
                                h
                            });
                            return Ok(SpawnedHelper {
                                host_pid: child_pid,
                                direct_child: false,
                                pidfd,
                                shm: channels.shm,
                                host_ctrl: channels.host_ctrl,
                                zygote_hello,
                                pipelined_sent: pipelined,
                            });
                        }
                        Err(ZygoteSpawnErr::ForkFailed(_)) => {
                            // Healthy Zygote returned a transient fork/send error (or was already
                            // latched `wedged` before sending): keep it alive so existing live
                            // children do not receive PR_SET_PDEATHSIG(SIGKILL).
                            if client.wedged.load(Ordering::Acquire) {
                                clear_zygote_premap_cache();
                            }
                            break;
                        }
                        Err(ZygoteSpawnErr::TimedOutAfterSend) => {
                            // Live Zygote timed out after `(shm, guest_ctrl)` were queued on its
                            // socket: keep Zygote alive for existing children, but discard this
                            // pair so any late unblock fails with EPIPE instead of sharing SHM/ctrl.
                            clear_zygote_premap_cache();
                            need_fresh_pair = true;
                            break;
                        }
                        Err(ZygoteSpawnErr::TransportDead(_)) => {
                            // Zygote died or socket broke: kill/reap it cleanly and discard the old
                            // `(shm, ctrl)` pair before retrying or falling back.
                            clear_zygote_premap_cache();
                            *guard = None;
                            need_fresh_pair = true;
                            pipelined = false;
                            if started_fresh {
                                break;
                            }
                            drop(channels);
                            channels = alloc_helper_channels()?;
                            need_fresh_pair = false;
                        }
                    }
                }
            }
        }
    }
    if need_fresh_pair || pipelined {
        // Drop old channels before allocating fresh ones so `host_ctrl` closes immediately, any
        // queued pipelined BootBatch is discarded, and any late Zygote child exits cleanly on EPIPE.
        drop(channels);
        channels = alloc_helper_channels()?;
    }
    let pid = spawn_via_persistent_thread(
        helper,
        Some(channels.shm.fd.as_raw_fd()),
        channels.guest_ctrl.as_raw_fd(),
        false,
    )?;
    drop(channels.guest_ctrl);
    Ok(SpawnedHelper {
        host_pid: pid,
        direct_child: true,
        pidfd: None,
        shm: channels.shm,
        host_ctrl: channels.host_ctrl,
        zygote_hello: None,
        pipelined_sent: false,
    })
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
    pub vdso_base: u64,
    pub vdso_len: u64,
    pub vvar_base: u64,
    pub vvar_len: u64,
    pub main_file_segs: Vec<(u64, u64, u64)>,
    pub interp_file_segs: Vec<(u64, u64, u64)>,
}

fn validate_boot_hello(hello: &BootHello) -> Result<(), LoadError> {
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
    Ok(())
}

fn recv_boot_hello(proc: &NativeProc) -> Result<BootHello, LoadError> {
    let mut hello = BootHello::default();
    {
        let ctrl = lock_unpoison(&proc.ctrl_op);
        recv_ctrl_exact(ctrl.sock.as_raw_fd(), as_wire_bytes_mut(&mut hello))
            .map_err(LoadError::Memory)?;
    }
    validate_boot_hello(&hello)?;
    Ok(hello)
}

enum BootSegBacking<'a> {
    None,
    Host(&'a std::fs::File),
    RawFd(RawFd),
    CachedExec(Arc<OwnedFd>),
    TempMemfd(OwnedFd),
}

impl BootSegBacking<'_> {
    fn raw_fd(&self) -> Option<RawFd> {
        match self {
            Self::None => None,
            Self::Host(f) => Some(f.as_raw_fd()),
            Self::RawFd(fd) => Some(*fd),
            Self::CachedExec(f) => Some(f.as_raw_fd()),
            Self::TempMemfd(f) => Some(f.as_raw_fd()),
        }
    }
}

/// Batches bootstrap `BootMsg`s and deduplicates transferred `SCM_RIGHTS` FDs into a single
/// `SOCK_SEQPACKET` datagram (auto-flushing when `flush_sock` is `Some` and an ELF exceeds
/// `BOOT_BATCH_MAX_MSGS` or `BOOT_BATCH_MAX_FDS`, or returning `E2BIG` in single-datagram
/// pipelined mode when `flush_sock` is `None`).
struct BootBatchBuilder<'a> {
    msgs: Vec<BootMsg>,
    fds: Vec<RawFd>,
    backings: Vec<BootSegBacking<'a>>,
    used_exec_memfd: bool,
}

impl<'a> BootBatchBuilder<'a> {
    fn new() -> Self {
        Self {
            msgs: Vec::with_capacity(16),
            fds: Vec::with_capacity(8),
            backings: Vec::with_capacity(16),
            used_exec_memfd: false,
        }
    }

    fn payload_bytes(&self) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                self.msgs.as_ptr().cast::<u8>(),
                std::mem::size_of_val(self.msgs.as_slice()),
            )
        }
    }

    fn clear(&mut self) {
        self.msgs.clear();
        self.fds.clear();
        self.backings.clear();
    }

    fn push_seg_to_sock(
        &mut self,
        flush_sock: Option<RawFd>,
        mut msg: BootMsg,
        backing: BootSegBacking<'a>,
    ) -> Result<(), Errno> {
        let raw_fd = backing.raw_fd();
        let need_new_fd = raw_fd.is_some_and(|fd| !self.fds.contains(&fd));
        if self.msgs.len() >= BOOT_BATCH_MAX_MSGS
            || (need_new_fd && self.fds.len() >= BOOT_BATCH_MAX_FDS)
        {
            match flush_sock {
                Some(sock) => self.flush_sock(sock, false)?,
                None => return Err(Errno::E2BIG),
            }
        }
        msg.aux1 = if let Some(fd) = raw_fd {
            let idx = if let Some(pos) = self.fds.iter().position(|&f| f == fd) {
                pos
            } else {
                let pos = self.fds.len();
                self.fds.push(fd);
                self.backings.push(backing);
                pos
            };
            idx as u64
        } else {
            BOOT_FD_NONE
        };
        if (msg.aux0 & u64::from(BOOT_MAP_FLAG_EXEC_MEMFD)) != 0 {
            self.used_exec_memfd = true;
        }
        self.msgs.push(msg);
        Ok(())
    }

    fn push_msg_to_sock(&mut self, flush_sock: Option<RawFd>, msg: BootMsg) -> Result<(), Errno> {
        if self.msgs.len() >= BOOT_BATCH_MAX_MSGS {
            match flush_sock {
                Some(sock) => self.flush_sock(sock, false)?,
                None => return Err(Errno::E2BIG),
            }
        }
        self.msgs.push(msg);
        Ok(())
    }

    fn flush_sock(&mut self, sock: RawFd, expect_ack: bool) -> Result<(), Errno> {
        if self.msgs.is_empty() {
            return Ok(());
        }
        let send_res = send_ctrl_fds(sock, self.payload_bytes(), &self.fds).and_then(|()| {
            if expect_ack {
                recv_boot_ack(sock)
            } else {
                Ok(())
            }
        });
        self.clear();
        send_res
    }

    /// Enqueues the buffered single-datagram batch onto `sock` without blocking (`MSG_DONTWAIT`),
    /// returning `Ok(true)` if sent, `Ok(false)` if the socket send buffer is full (`EAGAIN`,
    /// leaving the batch intact), or `Err` on transport error.
    fn try_flush_nonblocking(&mut self, sock: RawFd) -> Result<bool, Errno> {
        if self.msgs.is_empty() {
            return Ok(true);
        }
        match send_ctrl_fds_flags(sock, self.payload_bytes(), &self.fds, libc::MSG_DONTWAIT) {
            Ok(()) => {
                self.clear();
                Ok(true)
            }
            Err(Errno::EAGAIN) => Ok(false),
            Err(e) => Err(e),
        }
    }

    #[cfg(test)]
    fn push_seg(
        &mut self,
        proc: &NativeProc,
        msg: BootMsg,
        backing: BootSegBacking<'a>,
    ) -> Result<(), Errno> {
        let sock = lock_unpoison(&proc.ctrl_op).sock.as_raw_fd();
        self.push_seg_to_sock(Some(sock), msg, backing)
    }

    #[cfg(test)]
    fn push_msg(&mut self, proc: &NativeProc, msg: BootMsg) -> Result<(), Errno> {
        let sock = lock_unpoison(&proc.ctrl_op).sock.as_raw_fd();
        self.push_msg_to_sock(Some(sock), msg)
    }

    #[cfg(test)]
    fn flush(&mut self, proc: &NativeProc, expect_ack: bool) -> Result<(), Errno> {
        let ctrl = lock_unpoison(&proc.ctrl_op);
        self.flush_sock(ctrl.sock.as_raw_fd(), expect_ack)
    }
}

/// Tiny stack-allocated cache deduplicating `FileIdentity::from_fd` (`fstat`) across `PT_LOAD`
/// segments of the same host file during `enqueue_plan_segments`.
struct FdIdentityCache {
    entries: [(RawFd, Option<FileIdentity>); 4],
    len: usize,
}

impl FdIdentityCache {
    fn new() -> Self {
        Self {
            entries: [(-1, None); 4],
            len: 0,
        }
    }

    fn get_or_stat(&mut self, fd: RawFd) -> Option<FileIdentity> {
        for &(cached_fd, id) in &self.entries[..self.len] {
            if cached_fd == fd {
                return id;
            }
        }
        let id = FileIdentity::from_fd(fd).ok();
        if self.len < self.entries.len() {
            self.entries[self.len] = (fd, id);
            self.len += 1;
        }
        id
    }
}

/// Checks if an unpatched, page-isolated, non-writable `PT_LOAD` segment can be shared directly
/// across processes via `MAP_PRIVATE` (host file for `PROT_READ`, or sealed `ExecMemfdCache` for
/// `PROT_EXEC`) rather than duplicating anonymous RAM per process.
fn try_direct_boot_segment<'a>(
    seg: &'a loader::NativeLoadSeg,
    file_id: FileIdentity,
    expected_epoch: u64,
    seg_start: u64,
    seg_len: u64,
    host_page: u64,
) -> Option<(BootMsg, BootSegBacking<'a>)> {
    let f = seg.host_file.as_ref()?;
    let page_mask = host_page - 1;
    let vaddr_off = seg.vaddr & page_mask;
    if seg_len == 0
        || seg.filesz == 0
        || seg.filesz != seg.memsz
        || (seg.file_off & page_mask) != vaddr_off
        || (seg.prot & libc::PROT_WRITE as u32) != 0
    {
        return None;
    }
    let map_off = seg.file_off - vaddr_off;
    let is_exec = (seg.prot & libc::PROT_EXEC as u32) != 0;
    let (flags, file_off, backing) = if is_exec {
        if memfd_exec_blocked() || seg_len > EXEC_CACHE_MAX_SEG_BYTES {
            return None;
        }
        let mfd = exec_memfd_get_or_create_with_id(
            f.as_raw_fd(),
            file_id,
            map_off,
            seg_len,
            expected_epoch,
        )
        .ok()?;
        (
            u64::from(BOOT_MAP_FLAG_DIRECT | BOOT_MAP_FLAG_EXEC_MEMFD),
            0,
            BootSegBacking::CachedExec(mfd.fd),
        )
    } else {
        let ok_size = file_id.file_size >= seg.file_off.saturating_add(seg.filesz)
            && file_id
                .file_size
                .checked_next_multiple_of(host_page)
                .is_some_and(|e| e >= map_off.saturating_add(seg_len));
        if !ok_size {
            return None;
        }
        (
            u64::from(BOOT_MAP_FLAG_DIRECT),
            map_off,
            BootSegBacking::Host(f),
        )
    };
    let msg = BootMsg {
        cmd: BOOT_CMD_MAP_SEG,
        prot: seg.prot,
        vaddr: seg_start,
        memsz: seg_len,
        file_off,
        filesz: seg_len,
        aux0: flags,
        aux1: BOOT_FD_NONE,
    };
    Some((msg, backing))
}

/// Attempts to map an isolated, non-writable, Fast-SVC-eligible executable `PT_LOAD` segment
/// (such as `ld-musl`, `ld-linux`, static PIE binaries, or `<= MAX_SVC_SCAN_SEG_BYTES` mains containing `svc #0`)
/// directly from a pre-patched sealed `ExecMemfdCache` entry with an appended PIC island at
/// `seg_start + FAST_SVC_PIC_ISLAND_DELTA`.
#[allow(clippy::too_many_arguments)]
fn try_direct_patched_boot_segment<'a>(
    plan: &NativeElfPlan,
    spans: &[(u64, u64)],
    placed_islands: &mut Vec<(u64, u64)>,
    vdso_layout: &GuestVdsoLayout,
    seg: &'a loader::NativeLoadSeg,
    file_id: FileIdentity,
    expected_epoch: u64,
    seg_start: u64,
    seg_len: u64,
    host_page: u64,
) -> Option<(BootMsg, BootSegBacking<'a>)> {
    let f = seg.host_file.as_ref()?;
    let page_mask = host_page - 1;
    let vaddr_off = seg.vaddr & page_mask;
    if memfd_exec_blocked()
        || seg_len == 0
        || seg_len > FAST_SVC_PIC_MAX_SEG_BYTES
        || seg.filesz == 0
        || seg.filesz != seg.memsz
        || (seg.file_off & page_mask) != vaddr_off
        || (seg.prot & libc::PROT_WRITE as u32) != 0
        || (seg.prot & libc::PROT_EXEC as u32) == 0
    {
        return None;
    }
    let abs_delta = FAST_SVC_PIC_ISLAND_DELTA.unsigned_abs();
    let island_va = if FAST_SVC_PIC_ISLAND_DELTA < 0 {
        if seg_start < GUEST_VA_MIN.saturating_add(abs_delta) {
            return None;
        }
        seg_start - abs_delta
    } else {
        let va = seg_start.checked_add(abs_delta)?;
        if va >= GUEST_VA_LIMIT {
            return None;
        }
        va
    };
    let map_off = seg.file_off - vaddr_off;
    let mfd = exec_memfd_get_or_create_patched_with_id(
        f.as_raw_fd(),
        file_id,
        map_off,
        seg_len,
        seg.file_off,
        seg.filesz,
        expected_epoch,
    )
    .ok()?;
    let flags = if mfd.island_len == 0 {
        u64::from(BOOT_MAP_FLAG_DIRECT | BOOT_MAP_FLAG_EXEC_MEMFD)
    } else {
        let island_end = island_va.checked_add(mfd.island_len)?;
        if island_end > GUEST_VA_LIMIT {
            return None;
        }
        let overlaps = |a0: u64, a1: u64| a0 < island_end && island_va < a1;
        if spans.iter().any(|&(s, e)| overlaps(s, e))
            || placed_islands.iter().any(|&(s, e)| overlaps(s, e))
        {
            return None;
        }
        let brk_start = plan
            .main_end
            .checked_next_multiple_of(host_page)
            .unwrap_or(MMAP_FLOOR);
        if brk_start < MMAP_FLOOR && overlaps(brk_start, MMAP_FLOOR) {
            return None;
        }
        if overlaps(STACK_TOP - STACK_SIZE, STACK_TOP) {
            return None;
        }
        let vdso_lo = if vdso_layout.vvar_len > 0 {
            vdso_layout.vvar_base.min(vdso_layout.vdso_base)
        } else {
            vdso_layout.vdso_base
        };
        if overlaps(vdso_lo, SIGRET_STUB_VA.saturating_add(host_page)) {
            return None;
        }
        let island_len_u32 = u32::try_from(mfd.island_len).ok()?;
        placed_islands.push((island_va, island_end));
        u64::from(BOOT_MAP_FLAG_DIRECT | BOOT_MAP_FLAG_EXEC_MEMFD | BOOT_MAP_FLAG_PATCHED_EXEC)
            | (u64::from(island_len_u32) << 32)
    };
    let msg = BootMsg {
        cmd: BOOT_CMD_MAP_SEG,
        prot: seg.prot,
        vaddr: seg_start,
        memsz: seg_len,
        file_off: 0,
        filesz: seg_len,
        aux0: flags,
        aux1: BOOT_FD_NONE,
    };
    Some((msg, BootSegBacking::CachedExec(mfd.fd)))
}

fn enqueue_plan_segments<'a>(
    flush_sock: Option<RawFd>,
    batch: &mut BootBatchBuilder<'a>,
    plan: &'a NativeElfPlan,
    vdso_layout: &GuestVdsoLayout,
    fast_flag: u64,
    host_page: u64,
) -> Result<(), LoadError> {
    // Always scan the dynamic linker and static binaries; for dynamically linked mains scan
    // segments <= MAX_SVC_SCAN_SEG_BYTES (32 MiB) so Go PIE toolchains (`go`, `compile`, etc.) get
    // pre-patched PIC memfds while huge C++/JS runtimes (`node`, Chromium) skip `.text` scanning
    // (seccomp stays 100% armed as fallback).
    let has_interp = plan.interp_path.is_some();
    let expected_epoch = exec_cache_epoch();
    let mut fd_ids = FdIdentityCache::new();
    let page_mask = host_page - 1;
    let spans: Vec<(u64, u64)> = plan
        .segments
        .iter()
        .map(|s| {
            let start = s.vaddr & !page_mask;
            let end = s
                .vaddr
                .saturating_add(s.memsz)
                .checked_next_multiple_of(host_page)
                .unwrap_or(u64::MAX);
            (start, end)
        })
        .collect();
    let mut placed_islands: Vec<(u64, u64)> = Vec::new();

    for (idx, seg) in plan.segments.iter().enumerate() {
        let (seg_start, seg_end) = spans[idx];
        let seg_len = seg_end.saturating_sub(seg_start);
        let isolated_pages = spans
            .iter()
            .enumerate()
            .all(|(j, &(os, oe))| j == idx || oe <= seg_start || os >= seg_end);
        let is_exec = (seg.prot & libc::PROT_EXEC as u32) != 0;
        let file_id = seg
            .host_file
            .as_ref()
            .and_then(|f| fd_ids.get_or_stat(f.as_raw_fd()));
        let scan_seg = if is_exec
            && fast_flag != 0
            && let Some(ref f) = seg.host_file
        {
            if seg.is_interp || !has_interp {
                true
            } else if seg.filesz <= MAX_SVC_SCAN_SEG_BYTES {
                match file_id {
                    Some(id) => exec_seg_has_patchable_svc_with_id(
                        f.as_raw_fd(),
                        id,
                        expected_epoch,
                        seg.vaddr,
                        seg.file_off,
                        seg.filesz,
                    ),
                    None => true,
                }
            } else {
                false
            }
        } else {
            false
        };

        let direct_opt = if isolated_pages && let Some(id) = file_id {
            if scan_seg {
                try_direct_patched_boot_segment(
                    plan,
                    &spans,
                    &mut placed_islands,
                    vdso_layout,
                    seg,
                    id,
                    expected_epoch,
                    seg_start,
                    seg_len,
                    host_page,
                )
            } else {
                try_direct_boot_segment(seg, id, expected_epoch, seg_start, seg_len, host_page)
            }
        } else {
            None
        };

        let (msg, backing) = if let Some(direct) = direct_opt {
            direct
        } else {
            let (file_off, backing) = if seg.filesz == 0 {
                (seg.file_off, BootSegBacking::None)
            } else if let Some(ref f) = seg.host_file {
                (seg.file_off, BootSegBacking::Host(f))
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
                (0, BootSegBacking::TempMemfd(mfd))
            } else {
                (seg.file_off, BootSegBacking::None)
            };
            let msg = BootMsg {
                cmd: BOOT_CMD_MAP_SEG,
                prot: seg.prot,
                vaddr: seg.vaddr,
                memsz: seg.memsz,
                file_off,
                filesz: seg.filesz,
                aux0: if scan_seg { fast_flag } else { 0 },
                aux1: BOOT_FD_NONE,
            };
            (msg, backing)
        };

        batch
            .push_seg_to_sock(flush_sock, msg, backing)
            .map_err(LoadError::Memory)?;
    }
    Ok(())
}

fn create_sealed_vdso_memfd(name: &std::ffi::CStr, img: &[u8], len: u64) -> Result<OwnedFd, i32> {
    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr(),
            (libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(last_errno(libc::ENOMEM).0);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw as RawFd) };
    let mut written = 0usize;
    while written < img.len() {
        let n = appine_hal::pwrite(fd.as_raw_fd(), &img[written..], written as u64)?;
        written += n;
    }
    if (img.len() as u64) < len {
        let zero = [0u8; 4096];
        let mut pos = img.len() as u64;
        while pos < len {
            let chunk = ((len - pos) as usize).min(zero.len());
            let n = appine_hal::pwrite(fd.as_raw_fd(), &zero[..chunk], pos)?;
            pos += n as u64;
        }
    }
    unsafe {
        let _ = libc::fcntl(
            fd.as_raw_fd(),
            libc::F_ADD_SEALS,
            libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE,
        );
    }
    Ok(fd)
}

fn vdso_svc_memfd(host_page: u64) -> Result<(RawFd, u64, u64), LoadError> {
    static VDSO_MEMFD: OnceLock<Result<(OwnedFd, u64, u64), i32>> = OnceLock::new();
    let res = VDSO_MEMFD.get_or_init(|| {
        let img = crate::vdso::svc_image();
        let len = (img.len() as u64)
            .checked_next_multiple_of(host_page)
            .ok_or(libc::ENOMEM)?;
        let fd = create_sealed_vdso_memfd(c"appine-native-vdso", img, len)?;
        Ok((fd, len, img.len() as u64))
    });
    match res {
        Ok((fd, len, filesz)) => Ok((fd.as_raw_fd(), *len, *filesz)),
        Err(e) => Err(LoadError::Memory(Errno(*e))),
    }
}

/// Builds a Fast-SVC-patched copy of `vdso::svc_image()` whose three clock `svc #0` sites
/// (`__kernel_clock_gettime`, `__kernel_gettimeofday`, `__kernel_clock_getres`) branch directly
/// into the fixed 3-stub block at `SIGRET_STUB_VA + NATIVE_VDSO_STUBS_OFF`, bypassing
/// `seccomp-bpf` `SIGSYS` traps while preserving exact `ret_pc = vdso_base + off + 8`.
fn build_patched_vdso_bytes(
    img: &[u8],
    clocks: [(u64, u32); 3],
    vdso_base: u64,
) -> Option<(Vec<u8>, [u32; 3])> {
    let mut patched = img.to_vec();
    let mut offs = [0u32; 3];
    for (i, &(off, _nr)) in clocks.iter().enumerate() {
        let site = off.checked_add(4)?;
        let end = off.checked_add(12)?;
        if (off & 3) != 0 || (off >> 2) > u64::from(u16::MAX) || end as usize > patched.len() {
            return None;
        }
        let s = site as usize;
        let insn = u32::from_le_bytes(patched[s..s + 4].try_into().ok()?);
        if insn != INSN_SVC0 {
            return None;
        }
        let site_va = vdso_base.checked_add(site)?;
        let stub_va = SIGRET_STUB_VA + NATIVE_VDSO_STUBS_OFF + (i as u64) * 32;
        if !in_arm64_branch_range(site_va as i64, stub_va as i64) {
            return None;
        }
        let br = encode_arm64_branch(false, site_va as i64, stub_va as i64);
        patched[s..s + 4].copy_from_slice(&br.to_le_bytes());
        offs[i] = off as u32;
    }
    Some((patched, offs))
}

struct PatchedVdsoMemfd {
    fd: OwnedFd,
    len: u64,
    filesz: u64,
    offs: [u32; 3],
}

fn vdso_svc_patched_memfd(host_page: u64) -> Result<(RawFd, u64, u64, [u32; 3]), LoadError> {
    static VDSO_PATCHED_MEMFD: OnceLock<Result<PatchedVdsoMemfd, i32>> = OnceLock::new();
    let res = VDSO_PATCHED_MEMFD.get_or_init(|| {
        let img = crate::vdso::svc_image();
        let len = (img.len() as u64)
            .checked_next_multiple_of(host_page)
            .ok_or(libc::ENOMEM)?;
        let vdso_base = SIGRET_STUB_VA.checked_sub(len).ok_or(libc::ENOMEM)?;
        let (patched, offs) =
            build_patched_vdso_bytes(img, crate::vdso::clocks(), vdso_base).ok_or(libc::EINVAL)?;
        let fd = create_sealed_vdso_memfd(c"appine-native-vdso-fast", &patched, len)?;
        Ok(PatchedVdsoMemfd {
            fd,
            len,
            filesz: patched.len() as u64,
            offs,
        })
    });
    match res {
        Ok(v) => Ok((v.fd.as_raw_fd(), v.len, v.filesz, v.offs)),
        Err(e) => Err(LoadError::Memory(Errno(*e))),
    }
}

struct GuestVdsoLayout {
    vdso_fd: RawFd,
    vdso_base: u64,
    vdso_len: u64,
    vdso_filesz: u64,
    vvar_base: u64,
    vvar_len: u64,
    patched: bool,
    clock_offs: [u32; 3],
}

/// Computes the immutable guest `[vvar]` and `[vdso]` layout strictly below `SIGRET_STUB_VA`
/// (< 256 GiB) so guest code never sees the host kernel's vDSO above the VA ceiling.
fn guest_vdso_layout(host_page: u64, fast_svc: bool) -> Result<GuestVdsoLayout, LoadError> {
    let (vdso_fd, vdso_len, vdso_filesz, patched, clock_offs) =
        if fast_svc && let Ok((fd, len, filesz, offs)) = vdso_svc_patched_memfd(host_page) {
            (fd, len, filesz, true, offs)
        } else {
            let (fd, len, filesz) = vdso_svc_memfd(host_page)?;
            (fd, len, filesz, false, [0; 3])
        };
    let vvar_len = crate::vdso::vvar()
        .and_then(|v| v.len.checked_next_multiple_of(host_page))
        .unwrap_or(0);
    let vdso_base = SIGRET_STUB_VA
        .checked_sub(vdso_len)
        .ok_or(LoadError::Memory(Errno::ENOMEM))?;
    let vvar_base = vdso_base
        .checked_sub(vvar_len)
        .ok_or(LoadError::Memory(Errno::ENOMEM))?;
    Ok(GuestVdsoLayout {
        vdso_fd,
        vdso_base,
        vdso_len,
        vdso_filesz,
        vvar_base,
        vvar_len,
        patched,
        clock_offs,
    })
}

fn enqueue_guest_vdso(
    flush_sock: Option<RawFd>,
    batch: &mut BootBatchBuilder<'_>,
    layout: &GuestVdsoLayout,
    map_vvar: bool,
) -> Result<(), LoadError> {
    if map_vvar && layout.vvar_len > 0 {
        let vvar_msg = BootMsg {
            cmd: BOOT_CMD_MAP_SEG,
            prot: libc::PROT_READ as u32,
            vaddr: layout.vvar_base,
            memsz: layout.vvar_len,
            file_off: 0,
            filesz: 0,
            aux0: u64::from(BOOT_MAP_FLAG_VVAR),
            aux1: BOOT_FD_NONE,
        };
        batch
            .push_seg_to_sock(flush_sock, vvar_msg, BootSegBacking::None)
            .map_err(LoadError::Memory)?;
    }

    let mut aux0 = u64::from(BOOT_MAP_FLAG_DIRECT | BOOT_MAP_FLAG_EXEC_MEMFD | BOOT_MAP_FLAG_VDSO);
    if layout.patched {
        aux0 |= u64::from(BOOT_MAP_FLAG_VDSO_PATCHED)
            | ((u64::from(layout.clock_offs[0]) >> 2) << 16)
            | ((u64::from(layout.clock_offs[1]) >> 2) << 32)
            | ((u64::from(layout.clock_offs[2]) >> 2) << 48);
    }
    let vdso_msg = BootMsg {
        cmd: BOOT_CMD_MAP_SEG,
        prot: (libc::PROT_READ | libc::PROT_EXEC) as u32,
        vaddr: layout.vdso_base,
        memsz: layout.vdso_len,
        file_off: 0,
        filesz: layout.vdso_filesz,
        aux0,
        aux1: BOOT_FD_NONE,
    };
    batch
        .push_seg_to_sock(flush_sock, vdso_msg, BootSegBacking::RawFd(layout.vdso_fd))
        .map_err(LoadError::Memory)?;
    Ok(())
}

struct BootSpec<'a> {
    plan: &'a NativeElfPlan,
    vdso_layout: &'a GuestVdsoLayout,
    host_page: u64,
    fast_svc: bool,
    guest_tid: i32,
}

impl BootSpec<'_> {
    fn fast_flag(&self) -> u64 {
        if self.fast_svc {
            u64::from(BOOT_GO_FLAG_FAST_SVC)
        } else {
            0
        }
    }

    fn go_msg(&self, stack_sp: u64) -> BootMsg {
        BootMsg {
            cmd: BOOT_CMD_GO,
            prot: self.fast_flag() as u32,
            vaddr: self.plan.entry,
            memsz: stack_sp,
            file_off: self.plan.main_end,
            filesz: MMAP_TOP,
            aux0: self.guest_tid as u64,
            aux1: SIGRET_STUB_VA,
        }
    }
}

fn boot_stack_msg(stack_img: &loader::NativeStackImage, inline: bool) -> BootMsg {
    let stack_base = STACK_TOP - STACK_SIZE;
    if inline {
        BootMsg {
            cmd: BOOT_CMD_MAP_STACK,
            prot: (libc::PROT_READ | libc::PROT_WRITE) as u32,
            vaddr: stack_base,
            memsz: STACK_SIZE,
            file_off: 0,
            filesz: 0,
            aux0: stack_img.sp,
            aux1: stack_img.bytes.len() as u64,
        }
    } else {
        BootMsg {
            cmd: BOOT_CMD_MAP_STACK,
            prot: (libc::PROT_READ | libc::PROT_WRITE) as u32,
            vaddr: stack_base,
            memsz: STACK_SIZE,
            ..BootMsg::default()
        }
    }
}

/// Populates `batch` with `PT_LOAD` segments, optional `[vvar]`/`[vdso]` mappings, stack setup,
/// and (when the initial stack fits inline in `NativeShm`) `BOOT_CMD_GO`.
/// Returns `true` when `BOOT_CMD_GO` was included inline (no `vm_write` round-trip needed).
fn populate_boot_batch<'a>(
    flush_sock: Option<RawFd>,
    batch: &mut BootBatchBuilder<'a>,
    shm: &ShmMapping,
    spec: &BootSpec<'a>,
    stack_img: &loader::NativeStackImage,
    vdso_premapped: bool,
) -> Result<bool, LoadError> {
    enqueue_plan_segments(
        flush_sock,
        batch,
        spec.plan,
        spec.vdso_layout,
        spec.fast_flag(),
        spec.host_page,
    )?;
    if !vdso_premapped {
        enqueue_guest_vdso(flush_sock, batch, spec.vdso_layout, true)?;
    } else if !spec.fast_svc {
        enqueue_guest_vdso(flush_sock, batch, spec.vdso_layout, false)?;
    }

    let inline_stack = stack_img.bytes.len() <= BOOT_INLINE_STACK_MAX;
    if inline_stack {
        shm.slot(0).write_boot_inline_stack(&stack_img.bytes);
        batch
            .push_msg_to_sock(flush_sock, boot_stack_msg(stack_img, true))
            .map_err(LoadError::Memory)?;
        batch
            .push_msg_to_sock(flush_sock, spec.go_msg(stack_img.sp))
            .map_err(LoadError::Memory)?;
    } else {
        batch
            .push_msg_to_sock(flush_sock, boot_stack_msg(stack_img, false))
            .map_err(LoadError::Memory)?;
    }
    Ok(inline_stack)
}

/// Completes a large-stack (`> BOOT_INLINE_STACK_MAX`) bootstrap after `BOOT_CMD_MAP_STACK` has
/// been acknowledged: writes the initial stack via `vm_write`, then sends `BOOT_CMD_GO` + ACK.
fn finish_large_stack_boot(
    proc: &NativeProc,
    spec: &BootSpec<'_>,
    stack_img: &loader::NativeStackImage,
) -> Result<(), LoadError> {
    vm_write(proc.host_pid, stack_img.sp, &stack_img.bytes).map_err(LoadError::Memory)?;
    let ctrl = lock_unpoison(&proc.ctrl_op);
    let ctrl_fd = ctrl.sock.as_raw_fd();
    let mut go_batch = BootBatchBuilder::new();
    go_batch
        .push_msg_to_sock(Some(ctrl_fd), spec.go_msg(stack_img.sp))
        .map_err(LoadError::Memory)?;
    go_batch
        .flush_sock(ctrl_fd, true)
        .map_err(LoadError::Memory)?;
    Ok(())
}

#[allow(clippy::type_complexity)]
fn collect_plan_file_segs(
    plan: &NativeElfPlan,
    host_page: u64,
) -> (Vec<(u64, u64, u64)>, Vec<(u64, u64, u64)>) {
    let page_mask = host_page - 1;
    let mut main_file_segs = Vec::new();
    let mut interp_file_segs = Vec::new();
    for seg in &plan.segments {
        if seg.filesz == 0 {
            continue;
        }
        let seg_start = seg.vaddr & !page_mask;
        let file_end = seg
            .vaddr
            .saturating_add(seg.filesz)
            .checked_next_multiple_of(host_page)
            .unwrap_or(seg_start);
        if file_end > seg_start {
            let file_off = seg.file_off & !page_mask;
            let entry = (seg_start, file_end - seg_start, file_off);
            if seg.is_interp {
                interp_file_segs.push(entry);
            } else {
                main_file_segs.push(entry);
            }
        }
    }
    (main_file_segs, interp_file_segs)
}

fn build_initial_stack_image(
    plan: &NativeElfPlan,
    args: &Args<'_>,
    host_page: u64,
    guest_vdso: u64,
    guest_hwcap: u64,
    guest_hwcap2: u64,
) -> Result<loader::NativeStackImage, LoadError> {
    let stack_base = STACK_TOP - STACK_SIZE;
    let mut random = [0u8; 16];
    appine_hal::fill_random(&mut random).map_err(|e| LoadError::Memory(Errno(e)))?;

    let mut auxv = Vec::with_capacity(21);
    if guest_vdso != 0 {
        auxv.push((AT_SYSINFO_EHDR, guest_vdso));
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
    Ok(stack_img)
}

fn send_warm_spare_boot_batch(
    spare_ctrl_fd: RawFd,
    shm: &ShmMapping,
    spec: &BootSpec<'_>,
    stack_img: &loader::NativeStackImage,
) -> Result<(bool, bool), LoadError> {
    let mut batch = BootBatchBuilder::new();
    batch
        .push_seg_to_sock(
            Some(spare_ctrl_fd),
            BootMsg {
                cmd: BOOT_CMD_ATTACH_SHM,
                ..Default::default()
            },
            BootSegBacking::RawFd(shm.fd.as_raw_fd()),
        )
        .map_err(LoadError::Memory)?;
    let inline_go =
        populate_boot_batch(Some(spare_ctrl_fd), &mut batch, shm, spec, stack_img, true)?;
    batch
        .flush_sock(spare_ctrl_fd, true)
        .map_err(LoadError::Memory)?;
    Ok((inline_go, batch.used_exec_memfd))
}

fn finish_spawned_native(
    proc: Arc<NativeProc>,
    host_tid: i32,
    plan: NativeElfPlan,
    vdso_layout: GuestVdsoLayout,
    host_page: u64,
    stack_img: loader::NativeStackImage,
    used_exec_memfd: bool,
) -> SpawnedNative {
    if used_exec_memfd {
        sync_memfd_exec_blocked(&proc);
    }
    let host_pid = proc.host_pid();
    let (main_file_segs, interp_file_segs) = collect_plan_file_segs(&plan, host_page);
    SpawnedNative {
        proc,
        host_pid,
        host_tid,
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
        vdso_base: vdso_layout.vdso_base,
        vdso_len: vdso_layout.vdso_len,
        vvar_base: vdso_layout.vvar_base,
        vvar_len: vdso_layout.vvar_len,
        main_file_segs,
        interp_file_segs,
    }
}

/// Spawns `libappine_native_guest.so`, maps ELF + interpreter segments, builds and writes the
/// initial stack with real host `AT_HWCAP`/`AT_HWCAP2` (including SME1!), populates the immutable
/// ID cache, and arms seccomp (plus Fast-SVC load-time ELF `.text` rewriting when enabled).
/// When `--zygote` is prewarmed, consumes a direct-handoff warm spare in 1 round-trip when
/// available, or pipelines `BootBatch` onto `host_ctrl` before sending `ZygoteReq`.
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
    let use_zygote = zygote_enabled(args.envp);
    let cap = reservation
        .explicit_cap
        .unwrap_or_else(default_max_native_procs);
    let want_spare = allow_zygote_warm_spare(cap, args.envp);
    let vdso_layout = guest_vdso_layout(host_page, fast_svc)?;
    let spec = BootSpec {
        plan: &plan,
        vdso_layout: &vdso_layout,
        host_page,
        fast_svc,
        guest_tid,
    };

    // 1. When `--zygote` is enabled and prewarmed, build the initial stack image up front so
    //    either the direct-handoff warm spare or the pipelined `BootBatch` path can use it.
    let premap_hello = if use_zygote {
        ensure_zygote_premap_hello(helper, host_page, want_spare)
    } else {
        None
    };
    let mut prebuilt_stack: Option<(u64, u64, loader::NativeStackImage)> = None;
    let mut pipelined = false;
    let mut pipelined_inline_go = false;
    let mut pipelined_used_exec_memfd = false;

    if let Some(hello) = premap_hello {
        let guest_hwcap = hello.hwcap;
        let guest_hwcap2 = hello.hwcap2 & !HWCAP2_MASK;
        HOST_HWCAP.store(guest_hwcap, Ordering::Relaxed);
        HOST_HWCAP2.store(guest_hwcap2, Ordering::Relaxed);
        let stack_img = build_initial_stack_image(
            &plan,
            args,
            host_page,
            vdso_layout.vdso_base,
            guest_hwcap,
            guest_hwcap2,
        )?;
        prebuilt_stack = Some((guest_hwcap, guest_hwcap2, stack_img));
    }

    // 2. Direct-handoff warm-spare fast path: consumes an already-forked helper directly with
    //    1 single IPC round-trip (`BOOT_CMD_ATTACH_SHM + BootBatch` -> `go_st`), skipping
    //    `create_ctrl_socketpair()`, `ZygoteReq`/`ZygoteResp`, and `--zygote` wakeup on the
    //    critical path. Falls through seamlessly on dead spare (`EPIPE`/`ECONNRESET`).
    if use_zygote
        && let Some(hello) = premap_hello
        && let Some(spare) = try_take_zygote_warm_spare(helper, want_spare)
    {
        let shm = ShmMapping::acquire().map_err(LoadError::Memory)?;
        let (_, _, stack_img) = prebuilt_stack
            .take()
            .expect("premap_hello implies prebuilt_stack");
        shm.write_initial_ids(initial_ids, true);
        match send_warm_spare_boot_batch(spare.ctrl_fd(), &shm, &spec, &stack_img) {
            Ok((inline_go, used_exec_memfd)) => {
                let (pid, pidfd, host_ctrl) = spare.into_parts();
                let proc = NativeProc::new_with_reservation(
                    pid,
                    false,
                    pidfd,
                    shm,
                    host_ctrl,
                    fast_svc,
                    reservation,
                );
                proc.mark_ids_prepopulated(false);
                if !inline_go {
                    finish_large_stack_boot(&proc, &spec, &stack_img)?;
                }
                return Ok(finish_spawned_native(
                    proc,
                    pid,
                    plan,
                    vdso_layout,
                    host_page,
                    stack_img,
                    used_exec_memfd,
                ));
            }
            Err(LoadError::Memory(Errno::EPIPE | Errno::ECONNRESET)) => {
                // Warm spare died concurrently before boot: drop it, restore `prebuilt_stack`,
                // and fall through to synchronous `--zygote` / direct spawn.
                drop(spare);
                drop(shm);
                prebuilt_stack = Some((hello.hwcap, hello.hwcap2 & !HWCAP2_MASK, stack_img));
            }
            Err(e) => return Err(e),
        }
    }

    // 3. Fallback path: allocate channels, pipeline `BootBatch` if prewarmed, and spawn synchronously.
    let channels = alloc_helper_channels().map_err(LoadError::Memory)?;
    if let Some((_, _, ref stack_img)) = prebuilt_stack {
        channels.shm.write_initial_ids(initial_ids, true);
        let mut batch = BootBatchBuilder::new();
        match populate_boot_batch(None, &mut batch, &channels.shm, &spec, stack_img, true) {
            Ok(inline_go) => match batch.try_flush_nonblocking(channels.host_ctrl.as_raw_fd()) {
                Ok(true) => {
                    pipelined = true;
                    pipelined_inline_go = inline_go;
                    pipelined_used_exec_memfd = batch.used_exec_memfd;
                }
                Ok(false) => {}
                Err(e) => return Err(LoadError::Memory(e)),
            },
            Err(LoadError::Memory(Errno::E2BIG)) => {
                // Multi-datagram ELF (> BOOT_BATCH_MAX_MSGS/FDS): fall back to post-spawn flush.
            }
            Err(e) => return Err(e),
        }
    }

    let SpawnedHelper {
        host_pid: pid,
        direct_child,
        pidfd,
        shm,
        host_ctrl,
        zygote_hello,
        pipelined_sent,
    } = spawn_helper_process(
        helper, use_zygote, want_spare, host_page, channels, pipelined,
    )
    .map_err(LoadError::Memory)?;

    // Wrap immediately in NativeProc so any early error kills/reaps `pid` and releases the reservation!
    let proc = NativeProc::new_with_reservation(
        pid,
        direct_child,
        pidfd,
        shm,
        host_ctrl,
        fast_svc,
        reservation,
    );

    let (hello, stack_img, used_exec_memfd) = if pipelined_sent {
        proc.mark_ids_prepopulated(false);
        let hello = zygote_hello.expect("pipelined Zygote spawn must carry BootHello");
        let (_, _, stack_img) = prebuilt_stack.expect("pipelined spawn must carry stack image");
        {
            let ctrl = lock_unpoison(&proc.ctrl_op);
            recv_boot_ack(ctrl.sock.as_raw_fd()).map_err(LoadError::Memory)?;
        }
        if !pipelined_inline_go {
            finish_large_stack_boot(&proc, &spec, &stack_img)?;
        }
        (hello, stack_img, pipelined_used_exec_memfd)
    } else {
        proc.set_ids(initial_ids);
        let (hello, vdso_premapped) = match zygote_hello {
            Some(h) => (h, true),
            None => (recv_boot_hello(&proc)?, false),
        };
        let guest_hwcap = hello.hwcap;
        let guest_hwcap2 = hello.hwcap2 & !HWCAP2_MASK;
        HOST_HWCAP.store(guest_hwcap, Ordering::Relaxed);
        HOST_HWCAP2.store(guest_hwcap2, Ordering::Relaxed);

        let stack_img = match prebuilt_stack {
            Some((h1, h2, img)) if h1 == guest_hwcap && h2 == guest_hwcap2 => img,
            _ => build_initial_stack_image(
                &plan,
                args,
                host_page,
                vdso_layout.vdso_base,
                guest_hwcap,
                guest_hwcap2,
            )?,
        };

        let (inline_go, used_exec_memfd) = {
            let ctrl = lock_unpoison(&proc.ctrl_op);
            let ctrl_fd = ctrl.sock.as_raw_fd();
            let mut batch = BootBatchBuilder::new();
            let inline_go = populate_boot_batch(
                Some(ctrl_fd),
                &mut batch,
                &proc.shm,
                &spec,
                &stack_img,
                vdso_premapped,
            )?;
            batch.flush_sock(ctrl_fd, true).map_err(LoadError::Memory)?;
            (inline_go, batch.used_exec_memfd)
        };
        if !inline_go {
            finish_large_stack_boot(&proc, &spec, &stack_img)?;
        }
        (hello, stack_img, used_exec_memfd)
    };

    Ok(finish_spawned_native(
        proc,
        hello.host_tid,
        plan,
        vdso_layout,
        host_page,
        stack_img,
        used_exec_memfd,
    ))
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
    robust_wakes: &[u64],
) -> NativeExit {
    if let Some(nt) = task.native.borrow_mut().as_mut() {
        nt.reply_exit(exit_is_group, clear_tid_for_exit, robust_wakes);
        nt.release_accounting();
    }
    task.sync.clear_native_ids();
    NativeExit::Exit
}

/// Synchronously fetches missing lazy GPRs and/or FP/NEON + `TPIDR_EL0` from the helper via
/// `ACT_FETCH_FP` -> `RPC_FP_SYNCED`. Caller must not hold the BKL.
fn fetch_lazy_regs_off_bkl(proc: &NativeProc, slot_idx: usize) -> bool {
    let slot = proc.shm.slot(slot_idx);
    slot.write_simple_reply(ACT_FETCH_FP, 0, 0);
    wake_guest_slot(slot);
    wait_slot_req(proc, slot_idx, None, None) == WaitResult::Ready
        && slot.read_op() == RPC_FP_SYNCED
}

/// Materializes lazy GPRs (`x[6..8]`, `x[9..31]`) and FP/NEON + `TPIDR_EL0` state from the
/// native helper into `cpu` via `ACT_FETCH_FP` when `ptrace::stop`, `coredump`, or
/// `signal::setup_frame` needs an exact full register snapshot.
/// Caller must hold zero `RefCell` borrows across `cx.unlocked`.
pub(crate) fn sync_lazy_fp(cx: &mut Cx<'_>, cpu: &mut Cpu) {
    let Some((proc, slot_idx, was_gprs_lazy)) = ({
        let nb = cx.task.native.borrow();
        nb.as_ref()
            .filter(|nt| nt.in_rpc && nt.lazy_regs != LazyRegs::None)
            .map(|nt| {
                (
                    Arc::clone(&nt.proc),
                    nt.slot_idx,
                    nt.lazy_regs == LazyRegs::GprsAndFp,
                )
            })
    }) else {
        return;
    };
    let fetched = cx.unlocked(|| fetch_lazy_regs_off_bkl(&proc, slot_idx));
    if fetched {
        proc.shm
            .slot(slot_idx)
            .load_missing_regs_into_cpu(cpu.state_mut(), was_gprs_lazy);
    }
    if let Some(nt) = cx.task.native.borrow_mut().as_mut() {
        nt.lazy_regs = LazyRegs::None;
        nt.lazy_fp_sigframes.clear();
    }
}

/// Materializes missing GPRs (+ FP/TPIDR) before `signal::setup_frame` when the active RPC skipped
/// GPR copying (`LazyRegs::GprsAndFp`); leaves `LazyRegs::FpOnly` untouched so
/// `DELIVER_SIG_KEEP_LIVE_FP` continues to avoid an extra round-trip when GPRs are already loaded.
pub(crate) fn sync_lazy_gprs(cx: &mut Cx<'_>, cpu: &mut Cpu) {
    let need = cx
        .task
        .native
        .borrow()
        .as_ref()
        .is_some_and(|nt| nt.in_rpc && nt.lazy_regs == LazyRegs::GprsAndFp);
    if need {
        sync_lazy_fp(cx, cpu);
    }
}

fn prepare_exit(cx: &mut Cx<'_>, cpu: Option<&mut Cpu>) -> (bool, u64, Vec<u64>) {
    if let Some(cpu) = cpu
        && cx.t.group.borrow().core.is_some()
    {
        sync_lazy_fp(cx, cpu);
    }
    let clear_tid = std::mem::take(&mut cx.t.clear_child_tid);
    let (head, _) = cx.task.robust_list.replace((0, 0));
    let mut robust_wakes = Vec::new();
    let kernel_futex =
        cx.t.group
            .borrow()
            .native_proc
            .as_ref()
            .is_some_and(|np| np.uses_kernel_futex());
    let mut clear_tid_for_helper = clear_tid;
    if head != 0 || clear_tid != 0 {
        let tid =
            cx.t.group
                .borrow()
                .pid_ns
                .vnr(cx.task.tid.get())
                .unwrap_or(0);
        let mut futexes = cx.shared.futexes();
        let mm = cx.mm();
        robust_wakes = crate::futex::exit_robust_list(&mut futexes, &mm, head, tid as u32);
        robust_wakes.sort_unstable();
        robust_wakes.dedup();
        // Zero clear_child_tid EXACTLY ONCE: if kernel futexes are active, zero & wake here and
        // pass 0 to ACT_EXIT_THREAD; otherwise let ACT_EXIT_THREAD zero & wake on host futex so
        // pthread_join cannot unmap & reuse the address before ACT_EXIT_THREAD writes to it.
        if clear_tid != 0 && kernel_futex {
            if mm.shared_with_others()
                && mm
                    .write(crate::uaccess::UserSlice::new(clear_tid, 4), &[0; 4])
                    .is_ok()
                && let Some(key) = mm.futex_key(clear_tid, false)
            {
                futexes.wake(key, 1, u32::MAX);
            }
            clear_tid_for_helper = 0;
        }
    }
    let exit_is_group = cx.t.group.borrow().threads.len() <= 1;
    cx.task.snapshot_native_cpu_for_exit();
    if exit_is_group {
        cx.t.group.borrow_mut().sample_rss(&cx.mm());
    }
    crate::syscall::flush_at_exit(cx);
    (exit_is_group, clear_tid_for_helper, robust_wakes)
}

fn flush_inline_out_via_vm(host_pid: i32, io: &NativeInlineIo) -> Result<(), Errno> {
    for s in &io.out_slices[..usize::from(io.out_cnt)] {
        let start = usize::from(s.off);
        let end = start + usize::from(s.len);
        vm_write(host_pid, s.va, &io.out_buf[start..end])?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reply_cpu_state(
    slot: SlotRef<'_>,
    fetch_target: Option<(&NativeProc, usize)>,
    cur: &mut CpuState,
    old_pc: u64,
    old_sp: u64,
    old_pstate: u64,
    force_full_restore: bool,
    is_sigreturn: bool,
    mut lazy_regs: LazyRegs,
    lazy_fp_sigframes: &[u64],
    inline_out: Option<&NativeInlineIo>,
    host_pid: i32,
) {
    if is_sigreturn
        || force_full_restore
        || cur.pc != old_pc
        || cur.sp != old_sp
        || crate::ptrace::pstate_of(cur) != old_pstate
    {
        debug_assert!(
            inline_out.is_none_or(|io| io.out_cnt == 0),
            "staged inline output must be flushed before pc/sp redirect"
        );
        if let Some(io) = inline_out
            && io.out_cnt > 0
        {
            let _ = flush_inline_out_via_vm(host_pid, io);
        }
        if !is_sigreturn
            && lazy_regs == LazyRegs::GprsAndFp
            && let Some((proc, slot_idx)) = fetch_target
        {
            // Rare redirect without setup_frame (e.g. unhandled ERESTARTSYS / ERESTART_RESTARTBLOCK):
            // materialize missing x[6..8]/x[9..31] + FP before writing back full CpuState.
            if fetch_lazy_regs_off_bkl(proc, slot_idx) {
                slot.load_missing_regs_into_cpu(cur, true);
            }
            lazy_regs = LazyRegs::None;
        }
        if !is_sigreturn && lazy_regs == LazyRegs::FpOnly {
            slot.store_gprs(cur);
            let count = lazy_fp_sigframes.len().min(64);
            let aux_u32 = DELIVER_SIG_KEEP_LIVE_FP | ((count as u32) << 8);
            if count <= 4 {
                let mut f = [0u64; 4];
                f[..count].copy_from_slice(&lazy_fp_sigframes[..count]);
                slot.write_reply(ACT_DELIVER_SIG, 0, aux_u32, f[0], f[1], f[2], f[3]);
            } else {
                slot.store_sigframe_vas(&lazy_fp_sigframes[..count]);
                slot.write_reply(ACT_DELIVER_SIG, 0, aux_u32, 0, 0, 0, 0);
            }
        } else {
            slot.store_cpu(cur);
            let act = if is_sigreturn {
                ACT_SIGRETURN
            } else {
                ACT_DELIVER_SIG
            };
            slot.write_simple_reply(act, 0, 0);
        }
    } else if let Some(io) = inline_out
        && io.out_cnt > 0
    {
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).action).write(ACT_RESUME);
            std::ptr::addr_of_mut!((*slot.ptr).ret).write(cur.x[0]);
        }
        slot.write_inline_out(
            &io.out_buf[..usize::from(io.out_used)],
            &io.out_slices,
            io.out_cnt,
        );
    } else {
        slot.write_resume_reply(cur.x[0]);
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
    let old_pstate = crate::ptrace::pstate_of(cpu.state());
    let mut clear_tid_for_exit = 0u64;
    let mut exit_is_group = false;
    let mut robust_wakes = Vec::new();
    let mut force_full_restore = false;
    let flow = crate::bug::catch(|| {
        let k = shared.lock();
        if let Some(nt) = task.native.borrow_mut().as_mut() {
            nt.in_rpc = true;
        }
        let mut state = task.state.borrow_mut();
        proc.drain_deferred_maps(&mut state.mm.borrow_mut());
        let mut cx = Cx::new(shared, k, task, &mut state);
        on_bkl(&mut cx);
        cx.task.sync.entry.forget_syscall(cpu.state());
        let flow = signal::deliver(&mut cx, cpu, false);
        force_full_restore = cx.task.trace.borrow().tracer.is_some();
        if let Flow::Exit = flow {
            (exit_is_group, clear_tid_for_exit, robust_wakes) = prepare_exit(&mut cx, Some(cpu));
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
        return Some(reply_exit_for_task(
            task,
            exit_is_group,
            clear_tid_for_exit,
            &robust_wakes,
        ));
    }
    let (lazy_regs, lazy_fp_sigframes) = if let Some(nt) = task.native.borrow_mut().as_mut() {
        nt.in_rpc = false;
        nt.take_lazy_regs()
    } else {
        (LazyRegs::None, Vec::new())
    };
    reply_cpu_state(
        proc.shm.slot(slot_idx),
        Some((proc, slot_idx)),
        cpu.state_mut(),
        old_pc,
        old_sp,
        old_pstate,
        force_full_restore,
        false,
        lazy_regs,
        &lazy_fp_sigframes,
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
    fork_resume: ForkResume,
    fast: &mut crate::syscall::fast::Fast,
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
        fast.refresh(shared, task, &st);
    }
    let mut aux_u32 = 0u32;
    let mut aux0 = 0u64;
    let mut aux1 = 0u64;
    if fork_resume.stack != 0 {
        aux_u32 |= FORK_RESUME_SET_SP;
        aux0 = fork_resume.stack;
    }
    if let Some(tls) = fork_resume.tls {
        aux_u32 |= FORK_RESUME_SET_TLS;
        aux1 = tls;
    }
    let slot = proc.shm.slot(slot_idx);
    slot.write_reply(ACT_RESUME, 0, aux_u32, aux0, aux1, 0, 0);
    wake_guest_slot(slot);
    Ok(())
}

enum MapFdLease {
    Cached(ExecMemfd),
    Direct(OwnedFd),
}

impl MapFdLease {
    fn resolve(source: MapFdSource, offset: u64, len: u64) -> Self {
        match source {
            MapFdSource::CachedExec(cached) => Self::Cached(cached),
            MapFdSource::DeferredExec {
                fd: src_fd,
                epoch,
                patched,
            } => {
                // Re-check MEMFD_EXEC_BLOCKED in case another helper latched it since stage_map_fd,
                // then populate sealed memfd strictly outside the kernel BKL.
                if !MEMFD_EXEC_BLOCKED.load(Ordering::Acquire) {
                    let res = if patched {
                        exec_memfd_get_or_create_patched(
                            src_fd.as_raw_fd(),
                            offset,
                            len,
                            offset,
                            len,
                            epoch,
                        )
                    } else {
                        exec_memfd_get_or_create(src_fd.as_raw_fd(), offset, len, epoch)
                    };
                    if let Ok(cached) = res {
                        return Self::Cached(cached);
                    }
                }
                Self::Direct(src_fd)
            }
            MapFdSource::Direct(src_fd) => Self::Direct(src_fd),
        }
    }

    fn as_raw_fd(&self) -> RawFd {
        match self {
            Self::Cached(mfd) => mfd.fd.as_raw_fd(),
            Self::Direct(fd) => fd.as_raw_fd(),
        }
    }

    fn is_exec_memfd(&self) -> bool {
        matches!(self, Self::Cached(_))
    }

    fn pic_island_len(&self) -> u64 {
        match self {
            Self::Cached(mfd) => mfd.island_len,
            Self::Direct(_) => 0,
        }
    }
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
    kick_after_pending: bool,
    req: PendingMapFd,
) -> Result<(), NativeExit> {
    let PendingMapFd {
        source,
        addr,
        len,
        prot,
        flags,
        offset,
        mut label,
        pinned,
        ovl_hold_id,
        scan_fast_svc,
        no_write,
        no_exec,
        shared_file_id,
        shm,
        map_flags,
        mnt,
        ack_mode,
    } = req;
    let fd_lease = MapFdLease::resolve(source, offset, len);
    let exec_memfd = fd_lease.is_exec_memfd();
    let pic_island_len = fd_lease.pic_island_len();
    let helper_offset = if exec_memfd { 0 } else { offset };

    let mut aux_flags = prot & 7;
    if pinned.is_some() {
        aux_flags |= MAP_FD_FLAG_PINNED | MAP_FD_FLAG_NO_REWRITE;
    } else {
        if !scan_fast_svc || (exec_memfd && pic_island_len == 0) {
            aux_flags |= MAP_FD_FLAG_NO_REWRITE;
        }
        if exec_memfd {
            aux_flags |= MAP_FD_FLAG_EXEC_MEMFD;
            if pic_island_len > 0 {
                aux_flags |= MAP_FD_FLAG_PATCHED_EXEC;
            }
        }
    }
    if no_write {
        aux_flags |= MAP_FD_FLAG_NO_WRITE;
    }
    if no_exec {
        aux_flags |= MAP_FD_FLAG_NO_EXEC;
    }
    if ack_mode == MapAckMode::SyncRpc {
        aux_flags |= MAP_FD_FLAG_ACK_VA;
    }

    let (record_seq, deferred_record) = if ack_mode == MapAckMode::DeferredPiggyback {
        if label.is_some() || shared_file_id.is_some() || mnt.is_some() {
            let (name, ino) = label.take().unwrap_or((None, 0));
            let seq = proc.alloc_map_seq();
            (
                seq,
                Some(DeferredMapRecord {
                    slot_idx,
                    seq,
                    offset,
                    name,
                    ino,
                    shared_file_id,
                    map_flags,
                    mnt,
                }),
            )
        } else {
            (0, None)
        }
    } else {
        (0, None)
    };

    let release_hold_now = |shared: &Arc<Shared>, task: &Rc<Task>| {
        if ovl_hold_id != 0 {
            let _k = shared.lock();
            task.res
                .borrow()
                .mm
                .borrow_mut()
                .native_release_ovl_hold(ovl_hold_id);
        }
    };

    // Hold `proc.ctrl_op` across `wait_ctrl_drained -> [wait_all_deferred_maps_done] ->
    // send_ctrl_fds -> wake_guest_slot` (and `wait_slot_req` for `SyncRpc`) so concurrent threads
    // never interleave `SCM_RIGHTS` FDs or reorder `MAP_FIXED` / `SyncRpc` against earlier
    // `DeferredPiggyback` mappings.
    let need_drain_before =
        ack_mode == MapAckMode::SyncRpc || (flags & crate::mm::flags::MAP_FIXED) != 0;
    let (wait_res, sync_flight) = {
        let mut ctrl = lock_unpoison(&proc.ctrl_op);
        if !wait_ctrl_drained(proc, ctrl.tx_seq)
            || !wait_fork_settled(proc)
            || (need_drain_before && !wait_all_deferred_maps_done(proc))
            || send_ctrl_fds(ctrl.sock.as_raw_fd(), &[0u8], &[fd_lease.as_raw_fd()]).is_err()
        {
            drop(ctrl);
            drop(fd_lease);
            release_hold_now(shared, task);
            return Err(handle_helper_death(shared, task, proc, slot_idx));
        }
        ctrl.tx_seq = ctrl.tx_seq.wrapping_add(1);
        drop(fd_lease);
        if let Some(rec) = deferred_record {
            proc.push_deferred_map(rec);
        }
        let slot = proc.shm.slot(slot_idx);
        slot.write_map_fd_reply(
            ovl_hold_id,
            aux_flags,
            addr,
            len,
            helper_offset,
            flags as u64,
            record_seq,
            pic_island_len,
        );
        wake_guest_slot(slot);
        if ack_mode == MapAckMode::SyncRpc {
            let res = wait_slot_req(proc, slot_idx, Some(&task.sync), Some(&task.event));
            let flight = (res == WaitResult::Ready).then(|| SyncMapFlightGuard::new(proc));
            (Some(res), flight)
        } else {
            (None, None)
        }
    };

    let Some(wait_res) = wait_res else {
        // Fast non-pinned path: 0 extra RPC. Relay any signal that arrived during mmap staging.
        if kick_after_pending {
            task.sync.kick_native();
        }
        return Ok(());
    };

    match wait_res {
        WaitResult::Ready => {}
        WaitResult::Aborted => {
            release_hold_now(shared, task);
            return Err(handle_slot_aborted(task));
        }
        WaitResult::HelperDead => {
            release_hold_now(shared, task);
            return Err(handle_helper_death(shared, task, proc, slot_idx));
        }
    }
    let slot = proc.shm.slot(slot_idx);
    let (map_op, map_res, map_len, map_commit_seq, map_unmapped_fixed) = (
        slot.read_op(),
        slot.read_aux0() as i64,
        slot.read_aux1(),
        slot.read_aux2(),
        slot.read_aux3() != 0,
    );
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
            let _flight = sync_flight;
            if map_op == RPC_MAP_DONE {
                if map_res >= 0 {
                    if label.is_some()
                        || pinned.is_some()
                        || shared_file_id.is_some()
                        || shm.is_some()
                        || mnt.is_some()
                    {
                        let (name, ino) = label.unwrap_or((None, 0));
                        let shm_entry = shm.map(|k| (k, map_res as u64));
                        cx.mm_mut().native_record_map_full(
                            map_res as u64,
                            map_len,
                            offset,
                            name,
                            ino,
                            pinned,
                            map_commit_seq,
                            shared_file_id,
                            shm_entry,
                            map_flags,
                            mnt,
                        );
                    } else if (flags & crate::mm::flags::MAP_FIXED) != 0 {
                        cx.mm_mut()
                            .native_unmap_up_to(map_res as u64, map_len, map_commit_seq);
                    }
                } else {
                    if map_unmapped_fixed && (flags & crate::mm::flags::MAP_FIXED) != 0 {
                        cx.mm_mut()
                            .native_unmap_up_to(addr, map_len, map_commit_seq);
                    }
                    if ovl_hold_id != 0 {
                        cx.mm_mut().native_release_ovl_hold(ovl_hold_id);
                    }
                }
            } else if ovl_hold_id != 0 {
                cx.mm_mut().native_release_ovl_hold(ovl_hold_id);
            }
            drop(_flight);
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
    let mut robust_wakes = Vec::new();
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
            (is_group_exit, clear_tid, robust_wakes) = prepare_exit(&mut cx, None);
        }
        r
    };
    if task.killed.get() || waited.is_err() {
        return Err(reply_exit_for_task(
            task,
            is_group_exit,
            clear_tid,
            &robust_wakes,
        ));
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

/// Syscalls for which `guest.c` copies a short NUL-terminated path (`a1`) into `NativeSlot`.
#[inline]
fn is_inline_path_syscall(nr: u64) -> bool {
    matches!(
        nr,
        34 | 35 | 48 | 53 | 54 | 56 | 78 | 79 | 88 | 291 | 437 | 439
    )
}

/// Syscalls eligible for the BKL-free inline fast path (`epoll_ctl`, `fcntl`, `faccessat`,
/// `read`, `write`, `writev`, `pread64`, `ppoll`, `readlinkat`, `newfstatat`, `fstat`,
/// `getpeername`, `recvfrom`, `statx`, `faccessat2`).
#[inline]
fn is_fast_inline_syscall(nr: u64) -> bool {
    matches!(
        nr,
        21 | 25 | 48 | 63 | 64 | 66 | 67 | 73 | 78 | 79 | 80 | 205 | 207 | 291 | 439
    )
}

/// Handles a side-effect-only `RPC_RELEASE_HOLD` request from the native helper.
fn handle_release_hold_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    proc: &NativeProc,
    slot: SlotRef<'_>,
) {
    let hold_id = slot.read_aux0();
    let unmap_seq = decode_unmap_seq_tag(slot.read_aux1());
    if let Some(seq) = unmap_seq {
        wait_unmap_fork_barrier(proc, seq);
    }
    {
        let _k = shared.lock();
        // Declared after `_k` so `UnmapCommitGuard::drop` runs under BKL after
        // `native_release_ovl_hold`, ensuring `execute_fork` never clones a pre-fork
        // released hold into a forked child.
        let _unmap_commit = unmap_seq.map(|seq| UnmapCommitGuard::new(proc, seq));
        if hold_id != 0 {
            task.res
                .borrow()
                .mm
                .borrow_mut()
                .native_release_ovl_hold(hold_id);
        }
    }
    slot.write_resume_reply(0);
    wake_guest_slot(slot);
}

enum FastNativeRpc {
    Handled,
    Fallback,
    Exit(NativeExit),
}

fn handle_fast_native_rpc_panic(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    slot: SlotRef<'_>,
    nr: u64,
) -> NativeExit {
    let old_pc = slot.read_pc();
    task.sleeping.store(false, Ordering::SeqCst);
    let (exit_is_group, clear_tid_for_exit, robust_wakes) = {
        let k = shared.lock();
        crate::bug::kill(
            &k,
            task,
            old_pc,
            format_args!("kernel panic in fast native syscall {nr}"),
        );
        let mut state = task.state.borrow_mut();
        let mut cx = Cx::new(shared, k, task, &mut state);
        prepare_exit(&mut cx, None)
    };
    if let Some(nt) = task.native.borrow_mut().as_mut() {
        nt.in_rpc = true;
    }
    reply_exit_for_task(task, exit_is_group, clear_tid_for_exit, &robust_wakes)
}

/// Attempts the BKL-free inline fast path for anonymous pipe `read` (63), anonymous pipe `write`
/// (64), and foreground PTY slave `write` (64). Runs cheap pre-checks inline before calling the
/// out-of-line transfer helper so non-fast `read`/`write` calls neither allocate the 4 KiB scratch
/// buffer nor inflate `run_loop`.
#[inline]
fn try_fast_native_pipe_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    nr: u64,
    args: &[u64; 6],
) -> FastNativeRpc {
    let fd = args[0] as i32;
    let len = args[2] as usize;
    let write = nr == 64;
    if fast.can_native_pipe_io(task, fd, len, write) {
        return try_fast_native_pipe_rpc_io(shared, task, fast, slot, nr, args);
    }
    if write && fast.can_native_tty_write(shared, task, fd, len) {
        return try_fast_native_tty_write_rpc(shared, task, fast, slot, args);
    }
    FastNativeRpc::Fallback
}

#[inline(never)]
fn try_fast_native_tty_write_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    args: &[u64; 6],
) -> FastNativeRpc {
    let fd = args[0] as i32;
    let buf_va = args[1];
    let len = args[2] as usize;
    let mut scratch =
        [const { std::mem::MaybeUninit::<u8>::uninit() }; crate::syscall::fast::FAST_TTY_MAX];
    match crate::bug::catch(|| {
        let data = slot.read_inline_in_slice(buf_va, &mut scratch[..len])?;
        fast.native_tty_write(shared, task, fd, data)
    }) {
        Some(Some(n)) => {
            slot.write_resume_reply(n as u64);
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(None) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, 64)),
    }
}

#[inline]
fn try_fast_native_tty_writev_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    args: &[u64; 6],
) -> FastNativeRpc {
    let fd = args[0] as i32;
    let iovcnt = args[2] as i32;
    if !fast.can_native_tty_writev(shared, task, fd, iovcnt) {
        return FastNativeRpc::Fallback;
    }
    try_fast_native_tty_writev_rpc_io(shared, task, fast, slot, fd, args[1], iovcnt as usize)
}

#[inline(never)]
fn try_fast_native_tty_writev_rpc_io(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    fd: i32,
    iov_va: u64,
    count: usize,
) -> FastNativeRpc {
    let mut iov_raw = [const { std::mem::MaybeUninit::<u8>::uninit() };
        crate::syscall::fast::FAST_NATIVE_TTY_IOV_MAX * 16];
    let mut scratch =
        [const { std::mem::MaybeUninit::<u8>::uninit() }; crate::syscall::fast::FAST_TTY_MAX];
    match crate::bug::catch(|| {
        let raw = slot.read_inline_in_slice(iov_va, &mut iov_raw[..count * 16])?;
        let mut total = 0usize;
        for i in 0..count {
            let off = i * 16;
            let base = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
            let len = usize::try_from(u64::from_le_bytes(
                raw[off + 8..off + 16].try_into().unwrap(),
            ))
            .ok()?;
            let next = total.checked_add(len)?;
            if next > crate::syscall::fast::FAST_TTY_MAX {
                return None;
            }
            if len > 0 {
                slot.read_inline_in_slice(base, &mut scratch[total..next])?;
            }
            total = next;
        }
        if total == 0 {
            return None;
        }
        // SAFETY: `read_inline_in_slice` initialized every byte in `scratch[..total]`.
        let data = unsafe { std::slice::from_raw_parts(scratch.as_ptr().cast::<u8>(), total) };
        fast.native_tty_write(shared, task, fd, data)
    }) {
        Some(Some(n)) => {
            slot.write_resume_reply(n as u64);
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(None) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, 66)),
    }
}

#[inline]
fn try_fast_native_ppoll_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    args: &[u64; 6],
) -> FastNativeRpc {
    let nfds = args[1] as usize;
    if !fast.can_native_ppoll(shared, task, nfds, args[3]) {
        return FastNativeRpc::Fallback;
    }
    try_fast_native_ppoll_rpc_io(shared, task, fast, slot, args[0], nfds, args[2])
}

#[inline(never)]
fn try_fast_native_ppoll_rpc_io(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    fds_va: u64,
    nfds: usize,
    timeout_va: u64,
) -> FastNativeRpc {
    let byte_len = nfds * 8;
    // Layout: [0..16] reserved for optional remaining `timespec`, [16..16 + byte_len] holds
    // `pollfd` entries in place so two-slice replies need no extra copy or second buffer.
    let mut out_uninit = [const { std::mem::MaybeUninit::<u8>::uninit() };
        16 + crate::syscall::fast::FAST_POLL_MAX * 8];
    let mut tmo_uninit = [const { std::mem::MaybeUninit::<u8>::uninit() }; 16];
    let can_write_timeout = timeout_va == 0 || slot.has_inline_out_cap(timeout_va, 16);
    match crate::bug::catch(|| {
        let tmo_opt: Option<&[u8; 16]> = if timeout_va == 0 {
            None
        } else {
            let tb = slot.read_inline_in_slice(timeout_va, &mut tmo_uninit)?;
            Some(tb.try_into().ok()?)
        };
        let poll_slice = if byte_len == 0 {
            &mut [][..]
        } else {
            slot.read_inline_in_slice(fds_va, &mut out_uninit[16..16 + byte_len])?;
            // SAFETY: `read_inline_in_slice` initialized every byte in `out_uninit[16..16 + byte_len]`.
            unsafe {
                std::slice::from_raw_parts_mut(
                    out_uninit.as_mut_ptr().add(16).cast::<u8>(),
                    byte_len,
                )
            }
        };
        fast.native_ppoll(shared, task, poll_slice, tmo_opt, can_write_timeout)
    }) {
        Some(Some((n, out_tmo))) => {
            match (out_tmo, byte_len) {
                (None, 0) => slot.write_resume_reply(n),
                (None, _) => {
                    // SAFETY: `out_uninit[16..16 + byte_len]` was initialized when `byte_len > 0`.
                    let poll_data = unsafe {
                        std::slice::from_raw_parts(
                            out_uninit.as_ptr().add(16).cast::<u8>(),
                            byte_len,
                        )
                    };
                    slot.write_inline_resume(n, fds_va, poll_data);
                }
                (Some(tb), _) => {
                    // SAFETY: writes 16 bytes into `out_uninit[0..16]`; `out_uninit[16..16 + byte_len]`
                    // was initialized when `byte_len > 0`.
                    let combined = unsafe {
                        std::ptr::copy_nonoverlapping(
                            tb.as_ptr(),
                            out_uninit.as_mut_ptr().cast::<u8>(),
                            16,
                        );
                        std::slice::from_raw_parts(out_uninit.as_ptr().cast::<u8>(), 16 + byte_len)
                    };
                    let mut slices = [NativeInlineSlice::default(); NATIVE_INLINE_MAX_SLICES];
                    slices[0] = NativeInlineSlice::new(timeout_va, 0, 16);
                    let cnt = if byte_len > 0 {
                        slices[1] = NativeInlineSlice::new(fds_va, 16, byte_len as u16);
                        2
                    } else {
                        1
                    };
                    unsafe {
                        std::ptr::addr_of_mut!((*slot.ptr).action).write(ACT_RESUME);
                        std::ptr::addr_of_mut!((*slot.ptr).ret).write(n);
                    }
                    slot.write_inline_out(combined, &slices, cnt);
                }
            }
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(None) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, 73)),
    }
}

struct FastRoPosGuard<'a> {
    pos: &'a crate::fd::FastRoPos,
    next_pos: u64,
}

impl Drop for FastRoPosGuard<'_> {
    fn drop(&mut self) {
        self.pos.unlock_fast(self.next_pos);
    }
}

/// BKL-free read-only regular-file `read` (63) and `pread64` (67) over cached clean store
/// `Arc<File>` descriptors. Keeps small reads covered by a surviving inline-output capability
/// on SHM `inline_out` (zero `process_vm_writev`), and fuses larger reads via off-BKL `pread` +
/// `vm_write_partial` without contending on the kernel BKL.
#[inline(never)]
fn try_fast_native_ro_reg_read_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    proc: &NativeProc,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    nr: u64,
    args: &[u64; 6],
) -> FastNativeRpc {
    const MAX_COPY: usize = 0x7fff_f000;
    enum ReadOut {
        Fallback,
        InlineWritten,
        Reply(u64),
    }

    let fd = args[0] as i32;
    let buf_va = args[1];
    let len = args[2] as usize;
    let is_pread = nr == 67;
    if is_pread && (args[3] as i64) < 0 {
        return FastNativeRpc::Fallback;
    }
    let Some(io) = fast.native_ro_reg_io(shared, task, fd) else {
        return FastNativeRpc::Fallback;
    };
    if len == 0 {
        slot.write_resume_reply(0);
        wake_guest_slot(slot);
        return FastNativeRpc::Handled;
    }

    match crate::bug::catch(|| -> ReadOut {
        let mut pos_guard = if is_pread {
            None
        } else {
            let Some(cur_pos) = io.pos.try_lock_fast() else {
                return ReadOut::Fallback;
            };
            Some(FastRoPosGuard {
                pos: &io.pos,
                next_pos: cur_pos,
            })
        };
        let base_pos = if is_pread {
            args[3]
        } else {
            pos_guard.as_ref().unwrap().next_pos
        };
        if base_pos.saturating_add(len as u64) > i64::MAX as u64 {
            return ReadOut::Fallback;
        }
        let want_total = len.min(MAX_COPY);
        let inline_cap = slot.nonstream_inline_out_cap(buf_va, proc.is_multithreaded());
        let mut chunk = crate::syscall::IoScratch::take(want_total.min(crate::syscall::IO_CHUNK));
        let Ok(batch) = pread_native_batch(
            proc.host_pid(),
            io.file.as_raw_fd(),
            &mut chunk,
            buf_va,
            base_pos,
            want_total,
            want_total,
            inline_cap,
        ) else {
            return ReadOut::Fallback;
        };
        match batch {
            NativeReadBatch::Eof => ReadOut::Reply(0),
            NativeReadBatch::InlineReady(k) => {
                if let Some(g) = pos_guard.as_mut() {
                    g.next_pos = base_pos + k as u64;
                }
                drop(pos_guard);
                slot.write_inline_resume(k as u64, buf_va, &chunk[..k]);
                ReadOut::InlineWritten
            }
            NativeReadBatch::Copied {
                bytes: 0,
                faulted: true,
            } => ReadOut::Reply(Errno::EFAULT.to_syscall_return()),
            NativeReadBatch::Copied { bytes, .. } => {
                if let Some(g) = pos_guard.as_mut() {
                    g.next_pos = base_pos + bytes as u64;
                }
                ReadOut::Reply(bytes as u64)
            }
        }
    }) {
        Some(ReadOut::InlineWritten) => {
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(ReadOut::Reply(ret)) => {
            slot.write_resume_reply(ret);
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(ReadOut::Fallback) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, nr)),
    }
}

#[inline(never)]
fn try_fast_native_epoll_ctl_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    args: &[u64; 6],
) -> FastNativeRpc {
    const EPOLL_CTL_ADD: u64 = 1;
    const EPOLL_CTL_DEL: u64 = 2;
    const EPOLL_CTL_MOD: u64 = 3;
    let op = args[1];
    match op {
        EPOLL_CTL_ADD | EPOLL_CTL_MOD => {
            // Linux checks `copy_from_user(&epds, event, 16)` before fd lookup / EPERM.
            if !slot.has_inline_in_slice(args[3], 16) {
                return FastNativeRpc::Fallback;
            }
        }
        EPOLL_CTL_DEL => {}
        _ => return FastNativeRpc::Fallback,
    }
    match crate::bug::catch(|| fast.native_epoll_ctl_eperm(task, args[0] as i32, args[2] as i32)) {
        Some(Some(res)) => {
            let ret = match res {
                Ok(v) => v,
                Err(e) => e.to_syscall_return(),
            };
            slot.write_resume_reply(ret);
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(None) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, 21)),
    }
}

#[inline(never)]
fn try_fast_native_fcntl_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    args: &[u64; 6],
) -> FastNativeRpc {
    match crate::bug::catch(|| fast.native_fcntl(shared, task, args[0] as i32, args[1] as u32)) {
        Some(Some(res)) => {
            let ret = match res {
                Ok(v) => v,
                Err(e) => e.to_syscall_return(),
            };
            slot.write_resume_reply(ret);
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(None) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, 25)),
    }
}

#[inline(never)]
fn try_fast_native_net_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    nr: u64,
    args: &[u64; 6],
) -> FastNativeRpc {
    match crate::bug::catch(|| match nr {
        205 => fast.native_getpeername(task, args[0] as i32),
        207 => fast.native_recvfrom(
            task,
            args[0] as i32,
            args[2] as usize,
            args[3] as u32,
            args[4],
        ),
        _ => None,
    }) {
        Some(Some(res)) => {
            let ret = match res {
                Ok(v) => v,
                Err(e) => e.to_syscall_return(),
            };
            slot.write_resume_reply(ret);
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(None) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, nr)),
    }
}

#[inline(never)]
fn try_fast_native_pipe_rpc_io(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    nr: u64,
    args: &[u64; 6],
) -> FastNativeRpc {
    let fd = args[0] as i32;
    let buf_va = args[1];
    let len = args[2] as usize;
    let write = nr == 64;
    let mut scratch = [const { std::mem::MaybeUninit::<u8>::uninit() }; crate::pipe::PIPE_BUF];
    match crate::bug::catch(|| {
        if write {
            let data = slot.read_inline_in_slice(buf_va, &mut scratch[..len])?;
            fast.native_pipe_write(shared, task, fd, data)
        } else {
            if !slot.has_inline_out_cap(buf_va, len) {
                return None;
            }
            fast.native_pipe_read(shared, task, fd, &mut scratch[..len])
        }
    }) {
        Some(Some(n)) => {
            if write {
                slot.write_resume_reply(n as u64);
            } else {
                // SAFETY: `native_pipe_read` initialized `scratch[..n]`.
                let data = unsafe { std::slice::from_raw_parts(scratch.as_ptr().cast::<u8>(), n) };
                slot.write_inline_resume(n as u64, buf_va, data);
            }
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(None) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, nr)),
    }
}

/// Attempts the BKL-free inline fast path for path-stat and read-only `fstat` syscalls.
/// Never reads non-atomic BKL-owned fields (such as `task.killed`).
#[allow(clippy::too_many_arguments)]
fn try_fast_native_rpc(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    fast: &crate::syscall::fast::Fast,
    slot: SlotRef<'_>,
    nr: u64,
    args: &[u64; 6],
    inline_path: Option<&[u8]>,
    out_buf: &mut [u8; NATIVE_FAST_OUT_MAX],
) -> FastNativeRpc {
    match crate::bug::catch(|| fast.native_syscall(shared, task, nr, args, inline_path, out_buf)) {
        Some(Some((res, out))) => {
            let ret = match res {
                Ok(v) => v,
                Err(e) => e.to_syscall_return(),
            };
            match out {
                crate::syscall::fast::NativeFastOut::Inline { va, len }
                    if res.is_ok() && len > 0 && len <= NATIVE_FAST_OUT_MAX =>
                {
                    slot.write_inline_resume(ret, va, &out_buf[..len]);
                }
                _ => {
                    slot.write_resume_reply(ret);
                }
            }
            wake_guest_slot(slot);
            FastNativeRpc::Handled
        }
        Some(None) => FastNativeRpc::Fallback,
        None => FastNativeRpc::Exit(handle_fast_native_rpc_panic(shared, task, slot, nr)),
    }
}

/// Runs a native guest thread until it exits or execs back into DBT.
pub(crate) fn run_loop(
    shared: &Arc<Shared>,
    task: &Rc<Task>,
    cpu: &mut Cpu,
    fast: &mut crate::syscall::fast::Fast,
) -> NativeExit {
    let entry = |doing, pc| Entry {
        tid: task.tid.get(),
        tgid: task.tgid,
        comm: task.comm.get(),
        doing,
        pc,
    };

    let mut preloaded_rpc = false;
    let mut entry_entered = true;
    // Reusable scratch buffers hoisted outside the RPC loop to avoid zeroing 768 B per RPC.
    let mut inline_path_buf = [0u8; NATIVE_INLINE_PATH_MAX];
    let mut fast_out_buf = [0u8; NATIVE_FAST_OUT_MAX];

    loop {
        let (proc, slot_idx, pending_fork, mut need_clear_reset_on_drop) = {
            let mut nb = task.native.borrow_mut();
            let Some(nt) = nb.as_mut() else {
                task.sync.clear_native_ids();
                return NativeExit::ToDbt;
            };
            let pf = std::mem::take(&mut nt.pending_fork_resume);
            (nt.proc.clone(), nt.slot_idx, pf, nt.reset_slot_on_drop)
        };

        // If this is a newly forked child, wait for its RPC_FORK_DONE, populate its immutable ID
        // cache, and reply ACT_RESUME(0) (applying any child stack / CLONE_SETTLS).
        if let Some(fork_resume) = pending_fork
            && let Err(exit) =
                complete_fork_child_handshake(shared, task, &proc, slot_idx, fork_resume, fast)
        {
            return exit;
        }

        sync_memfd_exec_blocked(&proc);
        let mut host_tid_known = task.sync.native_ids().1 > 0;

        // Inner fast-path loop: hoists `(proc, slot_idx, host_tid_known)` across consecutive
        // BKL-free stat/pipe/release-hold RPCs without touching `Arc`, `RefCell`, `entry.leave`,
        // or `shm.hdr` per RPC.
        let (op, nr, args, inline_path_len) = loop {
            // Wait outside the BKL for the helper thread to trap a syscall / kick / fault.
            if !preloaded_rpc {
                if entry_entered {
                    shared.resume_checks();
                    task.sync.entry.leave();
                    entry_entered = false;
                }
                if let Err(exit) = wait_slot_or_exit(shared, task, &proc, slot_idx) {
                    return exit;
                }
            } else {
                preloaded_rpc = false;
            }

            // Once the helper has trapped on this slot, the helper owns transitioning it to SLOT_FREE.
            if need_clear_reset_on_drop {
                if let Some(nt) = task.native.borrow_mut().as_mut() {
                    nt.reset_slot_on_drop = false;
                }
                need_clear_reset_on_drop = false;
            }

            let slot = proc.shm.slot(slot_idx);
            if !host_tid_known {
                let htid = slot.host_tid().load(Ordering::Acquire);
                if htid > 0 {
                    task.sync.set_native_ids(proc.host_pid(), htid);
                    proc.note_live_tid(htid);
                    host_tid_known = true;
                }
            }

            let op = slot.read_op();
            if op == RPC_RELEASE_HOLD {
                handle_release_hold_rpc(shared, task, &proc, slot);
                continue;
            }
            let nr = slot.read_nr();
            let args = slot.read_args();
            let inline_path_len = if op == RPC_SYSCALL && is_inline_path_syscall(nr) {
                slot.read_inline_path_into(&mut inline_path_buf)
            } else {
                None
            };

            if op == RPC_SYSCALL && is_fast_inline_syscall(nr) && !task.sync.native_kick_pending() {
                let rpc = match nr {
                    21 => try_fast_native_epoll_ctl_rpc(shared, task, fast, slot, &args),
                    25 => try_fast_native_fcntl_rpc(shared, task, fast, slot, &args),
                    63 => match try_fast_native_pipe_rpc(shared, task, fast, slot, nr, &args) {
                        FastNativeRpc::Fallback => try_fast_native_ro_reg_read_rpc(
                            shared, task, &proc, fast, slot, nr, &args,
                        ),
                        other => other,
                    },
                    64 => try_fast_native_pipe_rpc(shared, task, fast, slot, nr, &args),
                    66 => try_fast_native_tty_writev_rpc(shared, task, fast, slot, &args),
                    67 => {
                        try_fast_native_ro_reg_read_rpc(shared, task, &proc, fast, slot, nr, &args)
                    }
                    73 => try_fast_native_ppoll_rpc(shared, task, fast, slot, &args),
                    205 | 207 => try_fast_native_net_rpc(shared, task, fast, slot, nr, &args),
                    _ => {
                        let inline_path =
                            inline_path_len.map(|len| &inline_path_buf[..len as usize]);
                        try_fast_native_rpc(
                            shared,
                            task,
                            fast,
                            slot,
                            nr,
                            &args,
                            inline_path,
                            &mut fast_out_buf,
                        )
                    }
                };
                match rpc {
                    FastNativeRpc::Handled => continue,
                    FastNativeRpc::Fallback => {}
                    FastNativeRpc::Exit(exit) => return exit,
                }
            }
            break (op, nr, args, inline_path_len);
        };

        let slot = proc.shm.slot(slot_idx);
        let (
            arg0,
            arg1,
            fault_esr,
            kick_restart,
            unmap_seq_tag,
            old_pc,
            old_sp,
            old_pstate,
            inline_hint,
            loaded_lazy_regs,
        ) = {
            let lazy_regs = slot.load_into_cpu(cpu.state_mut());
            let hint = inline_path_len.map(|len| (args[1], inline_path_buf, len));
            (
                args[0],
                args[1],
                args[2],
                slot.read_aux0(),
                slot.read_aux1(),
                slot.read_pc(),
                slot.read_sp(),
                crate::ptrace::pstate_of(cpu.state()),
                hint,
                lazy_regs,
            )
        };
        let fault_addr = arg0;
        let fault_code = arg1 as i32;
        let unmap_seq = decode_unmap_seq_tag(unmap_seq_tag);
        if let Some(seq) = unmap_seq {
            wait_unmap_fork_barrier(&proc, seq);
        }

        let doing = match op {
            RPC_SYSCALL => Doing::Syscall(nr),
            RPC_FAULT => Doing::Fault,
            _ => Doing::Kick,
        };
        crate::kernel::doing(entry(doing, old_pc));
        task.sync.entry.enter(cpu.state(), op == RPC_SYSCALL);
        entry_entered = true;

        let mut clear_tid_for_exit = 0u64;
        let mut exit_is_group = false;
        let mut robust_wakes = Vec::new();
        let mut pending_action: Option<PendingAction> = None;
        let mut kick_after_pending = false;
        let mut force_full_restore = false;

        let flow = crate::bug::catch(|| {
            let k = shared.lock();
            // Declared after `k` so `UnmapCommitGuard::drop` runs while still holding the BKL,
            // guaranteeing `mm.native_maps` is updated before `wait_pre_fork_unmaps_committed`
            // unblocks `execute_fork`.
            let _unmap_commit = unmap_seq.map(|seq| UnmapCommitGuard::new(&proc, seq));
            if let Some(nt) = task.native.borrow_mut().as_mut() {
                nt.in_rpc = true;
                nt.lazy_regs = loaded_lazy_regs;
                nt.lazy_fp_sigframes.clear();
            }
            let mut state = task.state.borrow_mut();
            proc.drain_deferred_maps(&mut state.mm.borrow_mut());
            let mut cx = Cx::new(shared, k, task, &mut state);
            let _inline_guard = InlineIoGuard(cx.task);
            if !matches!(op, RPC_UNMAP_NOTIFY | RPC_MREMAP_NOTIFY) {
                cx.task.sync.clear_native_kick();
                cx.task.event.clear();
            }
            let mut flow = if cx.task.killed.get() {
                Flow::Exit
            } else {
                match op {
                    RPC_SYSCALL => {
                        if matches!(nr, 449 | 454 | 455 | 456)
                            || (nr == 98 && matches!(args[1] & 0x7f, 6 | 7 | 8 | 11 | 12 | 13))
                        {
                            proc.enable_kernel_futex();
                        }
                        let ovl_start_epoch = cx.t.vfs.as_ref().and_then(|v| {
                            shared
                                .ovl_stat()
                                .snapshot_epoch(v.store().host_writer_state())
                        });
                        *cx.task.native_inline_path.borrow_mut() = inline_hint;
                        *cx.task.native_last_stat_out.borrow_mut() = None;
                        cx.task.native_last_stat_ovl_mnt.set(None);
                        {
                            let slot = proc.shm.slot(slot_idx);
                            let mut slot_io = cx.task.native_inline_io.borrow_mut();
                            if slot.has_inline_io() {
                                let io = slot_io
                                    .get_or_insert_with(|| Box::new(NativeInlineIo::default()));
                                slot.load_inline_io(io);
                                cx.task.native_inline_active.set(true);
                            } else {
                                if let Some(io) = slot_io.as_deref_mut() {
                                    io.clear_all();
                                }
                                cx.task.native_inline_active.set(false);
                            }
                        }
                        let f = syscall::dispatch(&mut cx, cpu);
                        *cx.task.native_inline_path.borrow_mut() = None;
                        let stat_out = cx.task.native_last_stat_out.borrow_mut().take();
                        let stat_ovl_mnt = cx.task.native_last_stat_ovl_mnt.take();
                        if matches!(f, Flow::Continue) {
                            fast.refresh(shared, cx.task, cx.t);
                            crate::syscall::fast::record_native_stat_cache(
                                shared,
                                &cx,
                                fast,
                                nr,
                                &args,
                                inline_hint
                                    .as_ref()
                                    .map(|(_, buf, len)| &buf[..*len as usize]),
                                ovl_start_epoch,
                                cpu.state().x[0] as i64,
                                stat_out,
                                stat_ovl_mnt,
                            );
                        }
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
                    RPC_UNMAP_NOTIFY => {
                        cx.mm_mut().native_unmap_up_to(arg0, arg1, args[2]);
                        crate::ipc::reap_shm(cx.k());
                        Flow::Continue
                    }
                    RPC_MREMAP_NOTIFY => {
                        let host_page = host_page_size();
                        if let (Some(old_aligned), Some(new_aligned)) = (
                            args[1].checked_next_multiple_of(host_page),
                            args[2]
                                .checked_next_multiple_of(host_page)
                                .filter(|&l| l != 0),
                        ) {
                            cx.mm_mut().native_mremap(
                                args[0],
                                old_aligned,
                                new_aligned,
                                args[3] as u32,
                                args[4],
                                args[5],
                            );
                            crate::ipc::reap_shm(cx.k());
                        }
                        Flow::Continue
                    }
                    _ => Flow::Continue,
                }
            };
            if let Flow::Continue = flow {
                force_full_restore = cx.task.trace.borrow().tracer.is_some();
                if op != RPC_SYSCALL {
                    fast.refresh(shared, cx.task, cx.t);
                }
                if let Some(nt) = cx.task.native.borrow_mut().as_mut() {
                    pending_action = nt.pending_action.take();
                }
                // If killed before an mmap PendingAction is sent to the helper, drop the staged
                // action cleanly without touching `proc.ctrl_op` and exit immediately.
                if cx.task.killed.get()
                    && matches!(
                        pending_action,
                        Some(
                            PendingAction::MapFd(_)
                                | PendingAction::MapAnon { .. }
                                | PendingAction::Unmap { .. }
                        )
                    )
                {
                    if let Some(PendingAction::MapFd(req)) = pending_action.take()
                        && req.ovl_hold_id != 0
                    {
                        cx.mm_mut().native_release_ovl_hold(req.ovl_hold_id);
                    }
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
            } else if let Flow::Exec = flow {
                fast.refresh(shared, cx.task, cx.t);
            }
            if let Flow::Exit = flow {
                (exit_is_group, clear_tid_for_exit, robust_wakes) =
                    prepare_exit(&mut cx, Some(cpu));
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
                clear_task_inline_io(task);
                return reply_exit_for_task(task, exit_is_group, clear_tid_for_exit, &robust_wakes);
            }
            Flow::Exec => {
                clear_task_inline_io(task);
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
                    Some(PendingAction::MapFd(req)) => {
                        if let Err(exit) = handle_pending_map_fd(
                            shared,
                            task,
                            cpu,
                            &proc,
                            slot_idx,
                            old_pc,
                            old_sp,
                            kick_after_pending,
                            req,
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
                    Some(PendingAction::Unmap { addr, len }) => {
                        let slot = proc.shm.slot(slot_idx);
                        slot.write_reply(ACT_UNMAP, 0, 0, addr, len, 0, 0);
                        wake_guest_slot(slot);
                        if kick_after_pending {
                            task.sync.kick_native();
                        }
                    }
                    Some(PendingAction::MlockOp {
                        sys_nr,
                        addr,
                        len,
                        flags,
                    }) => {
                        let slot = proc.shm.slot(slot_idx);
                        slot.write_reply(ACT_MLOCK_OP, 0, sys_nr, addr, len, flags, 0);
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
                        let (lazy_regs, lazy_fp_sigframes) = task
                            .native
                            .borrow_mut()
                            .as_mut()
                            .map_or((LazyRegs::None, Vec::new()), NativeThread::take_lazy_regs);
                        let mut io_borrow = task.native_inline_io.borrow_mut();
                        reply_cpu_state(
                            proc.shm.slot(slot_idx),
                            Some((&proc, slot_idx)),
                            cpu.state_mut(),
                            old_pc,
                            old_sp,
                            old_pstate,
                            force_full_restore,
                            is_sigreturn,
                            lazy_regs,
                            &lazy_fp_sigframes,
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

/// Parsed guest VMA from the native helper's `/proc/<host_pid>/smaps`, filtered strictly to
/// `< GUEST_VA_LIMIT` (excising `SIGRET_STUB_VA`) and overlaid with Appine guest labels/flags.
pub(crate) struct NativeSmapEntry {
    pub start: u64,
    pub end: u64,
    pub prot: u32,
    pub shared: bool,
    pub offset: u64,
    pub ino: u64,
    pub name: Option<Vec<u8>>,
    pub size_kb: u64,
    pub rss_kb: u64,
    pub pss_kb: u64,
    pub pss_dirty_kb: u64,
    pub shared_clean_kb: u64,
    pub shared_dirty_kb: u64,
    pub private_clean_kb: u64,
    pub private_dirty_kb: u64,
    pub referenced_kb: u64,
    pub anonymous_kb: u64,
    pub swap_kb: u64,
    pub swap_pss_kb: u64,
    pub locked_kb: u64,
    pub is_file: bool,
    pub is_shmem: bool,
    pub may_write: bool,
    pub may_exec: bool,
    pub growsdown: bool,
    pub locked: bool,
    pub dontfork: bool,
    pub accounted: bool,
    pub noreserve: bool,
    pub wipeonfork: bool,
    pub dontdump: bool,
    pub mergeable: bool,
    pub droppable: bool,
    pub sealed: bool,
}

fn parse_kb_field(rest: &str) -> u64 {
    rest.split_whitespace()
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Parses a `<hex_start>-<hex_end>` `/proc/<pid>/maps` range token strictly below `GUEST_VA_LIMIT`.
fn parse_guest_maps_range(token: &str) -> Option<(u64, u64)> {
    let (s_str, e_str) = token.split_once('-')?;
    let start = u64::from_str_radix(s_str, 16).ok()?;
    let end = u64::from_str_radix(e_str, 16).ok()?;
    if start >= GUEST_VA_LIMIT || end > GUEST_VA_LIMIT || end <= start {
        return None;
    }
    Some((start, end))
}

/// Splits `[start, end)` around the helper's internal `SIGRET_STUB_VA..stub_end` page, invoking
/// `visit` for each remaining guest sub-interval.
fn excise_stub_page(
    start: u64,
    end: u64,
    stub_start: u64,
    stub_end: u64,
    mut visit: impl FnMut(u64, u64),
) {
    if end <= stub_start || start >= stub_end {
        visit(start, end);
    } else {
        if start < stub_start {
            visit(start, stub_start);
        }
        if end > stub_end {
            visit(stub_end, end);
        }
    }
}

fn parse_perms(perms: &str) -> (u32, bool) {
    let b = perms.as_bytes();
    let mut prot = 0u32;
    if b.first() == Some(&b'r') {
        prot |= appine_engine::prot::READ;
    }
    if b.get(1) == Some(&b'w') {
        prot |= appine_engine::prot::WRITE;
    }
    if b.get(2) == Some(&b'x') {
        prot |= appine_engine::prot::EXEC;
    }
    let shared = b.get(3) == Some(&b's');
    (prot, shared)
}

fn format_vma_perms(prot: u32, shared: bool) -> [u8; 4] {
    [
        if prot & appine_engine::prot::READ != 0 {
            b'r'
        } else {
            b'-'
        },
        if prot & appine_engine::prot::WRITE != 0 {
            b'w'
        } else {
            b'-'
        },
        if prot & appine_engine::prot::EXEC != 0 {
            b'x'
        } else {
            b'-'
        },
        if shared { b's' } else { b'p' },
    ]
}

fn write_native_vma_header(
    out: &mut String,
    (start, end): (u64, u64),
    perms: &str,
    offset: u64,
    ino: u64,
    name: Option<&[u8]>,
    vfs: Option<&crate::vfs::Vfs>,
) {
    use std::fmt::Write;
    let dev = if ino != 0 { "08:01" } else { "00:00" };
    let prefix = format!("{start:08x}-{end:08x} {perms} {offset:08x} {dev} {ino} ");
    match name {
        Some(raw_name) => {
            let rendered = if ino != 0
                && let Some(v) = vfs
                && crate::vfs::fuse::id_of(ino).is_none()
            {
                crate::pseudo::mark_deleted(v.store(), ino, raw_name.to_vec())
            } else {
                raw_name.to_vec()
            };
            let escaped = String::from_utf8_lossy(&rendered).replace('\n', "\\012");
            let _ = writeln!(out, "{prefix:<73}{escaped}");
        }
        None if perms.ends_with('s') => {
            let _ = writeln!(out, "{prefix:<73}/dev/zero (deleted)");
        }
        None => {
            let _ = writeln!(out, "{prefix}");
        }
    }
}

struct CoalescedNativeLabel<'a> {
    end: u64,
    offset: u64,
    ino: u64,
    name: Option<&'a [u8]>,
    flags: u8,
}

/// Returns the coalesced native label span for `cur` within a single host VMA `[seg_start,
/// seg_end)`, coalescing adjacent compatible `mm.native_maps` entries (same `name`, `ino`,
/// `flags`, and contiguous file offset) so `/proc/<pid>/{maps,smaps}` matches host-merged VMAs
/// (for example after `mremap` moves a split file page back into place).
fn coalesced_native_label(
    mm: &crate::mm::Mm,
    cur: u64,
    seg_end: u64,
) -> Option<CoalescedNativeLabel<'_>> {
    let (entry_start, entry) = mm.native_label_for(cur, seg_end)?;
    let offset = entry.offset.saturating_add(cur - entry_start);
    let mut end = seg_end.min(entry.end);
    while end < seg_end {
        let Some((next_start, next_entry)) = mm.native_label_for(end, seg_end) else {
            break;
        };
        let next_off = next_entry.offset.saturating_add(end - next_start);
        let expected_off = offset.saturating_add(end - cur);
        if next_entry.name == entry.name
            && next_entry.ino == entry.ino
            && next_entry.flags == entry.flags
            && next_off == expected_off
        {
            end = seg_end.min(next_entry.end);
        } else {
            break;
        }
    }
    Some(CoalescedNativeLabel {
        end,
        offset,
        ino: entry.ino,
        name: entry.name.as_deref(),
        flags: entry.flags,
    })
}

/// Parses the helper's `/proc/<host_pid>/smaps`, filtering to strictly `< GUEST_VA_LIMIT`,
/// excising `SIGRET_STUB_VA`, and overlaying Appine guest labels, inodes, and `noexec`/`nowrite`
/// flags from `mm`.
pub(crate) fn parse_proc_smaps(host_pid: i32, mm: &crate::mm::Mm) -> Vec<NativeSmapEntry> {
    let Ok(raw) = std::fs::read_to_string(format!("/proc/{host_pid}/smaps")) else {
        return Vec::new();
    };
    let host_page = host_page_size();
    let stub_start = SIGRET_STUB_VA;
    let stub_end = SIGRET_STUB_VA.saturating_add(host_page);

    #[derive(Default)]
    struct RawBlock {
        start: u64,
        end: u64,
        prot: u32,
        shared: bool,
        rss_kb: u64,
        pss_kb: u64,
        pss_dirty_kb: u64,
        shared_clean_kb: u64,
        shared_dirty_kb: u64,
        private_clean_kb: u64,
        private_dirty_kb: u64,
        referenced_kb: u64,
        anonymous_kb: u64,
        swap_kb: u64,
        swap_pss_kb: u64,
        locked_kb: u64,
        may_write: bool,
        may_exec: bool,
        growsdown: bool,
        locked: bool,
        dontfork: bool,
        accounted: bool,
        noreserve: bool,
        wipeonfork: bool,
        dontdump: bool,
        mergeable: bool,
        droppable: bool,
        sealed: bool,
    }

    let mut blocks: Vec<RawBlock> = Vec::new();
    let mut cur: Option<RawBlock> = None;

    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        if let Some((s_str, e_str)) = first.split_once('-')
            && let (Ok(start), Ok(end)) = (
                u64::from_str_radix(s_str, 16),
                u64::from_str_radix(e_str, 16),
            )
            && let Some(perms) = parts.next()
        {
            if let Some(prev) = cur.take() {
                blocks.push(prev);
            }
            if start >= GUEST_VA_LIMIT || end > GUEST_VA_LIMIT || end <= start {
                continue;
            }
            let (prot, shared) = parse_perms(perms);
            cur = Some(RawBlock {
                start,
                end,
                prot,
                shared,
                may_write: true,
                may_exec: true,
                ..Default::default()
            });
            continue;
        }
        let Some(blk) = cur.as_mut() else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("Rss:") {
            blk.rss_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Pss:") {
            blk.pss_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Pss_Dirty:") {
            blk.pss_dirty_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Shared_Clean:") {
            blk.shared_clean_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Shared_Dirty:") {
            blk.shared_dirty_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Private_Clean:") {
            blk.private_clean_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Private_Dirty:") {
            blk.private_dirty_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Referenced:") {
            blk.referenced_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Anonymous:") {
            blk.anonymous_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Swap:") {
            blk.swap_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("SwapPss:") {
            blk.swap_pss_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("Locked:") {
            blk.locked_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("VmFlags:") {
            blk.may_write = false;
            blk.may_exec = false;
            for f in rest.split_whitespace() {
                match f {
                    "mw" => blk.may_write = true,
                    "me" => blk.may_exec = true,
                    "gd" => blk.growsdown = true,
                    "lo" => blk.locked = true,
                    "dc" => blk.dontfork = true,
                    "ac" => blk.accounted = true,
                    "nr" => blk.noreserve = true,
                    "wf" => blk.wipeonfork = true,
                    "dd" => blk.dontdump = true,
                    "mg" => blk.mergeable = true,
                    "dp" => blk.droppable = true,
                    "sl" => blk.sealed = true,
                    _ => {}
                }
            }
        }
    }
    if let Some(prev) = cur.take() {
        blocks.push(prev);
    }

    let mut out = Vec::with_capacity(blocks.len());
    for blk in blocks {
        let total_len = blk.end.saturating_sub(blk.start).max(1);
        let scale = |val: u64, sub_len: u64| -> u64 {
            if sub_len >= total_len {
                val
            } else {
                (val.saturating_mul(sub_len) / total_len) & !3u64
            }
        };
        excise_stub_page(
            blk.start,
            blk.end,
            stub_start,
            stub_end,
            |seg_start, seg_end| {
                let mut pos = seg_start;
                while pos < seg_end {
                    let (sub_end, offset, ino, name, eflags) =
                        if let Some(lbl) = coalesced_native_label(mm, pos, seg_end) {
                            (
                                lbl.end,
                                lbl.offset,
                                lbl.ino,
                                lbl.name.map(Vec::from),
                                lbl.flags,
                            )
                        } else {
                            let next = mm
                                .native_next_map_after(pos)
                                .map_or(seg_end, |n| n.min(seg_end));
                            (next, 0, 0, None, 0)
                        };
                    let sub_len = sub_end.saturating_sub(pos);
                    let is_stack = name.as_deref() == Some(b"[stack]");
                    let is_vdso_or_vvar =
                        matches!(name.as_deref(), Some(b"[vdso]") | Some(b"[vvar]"));
                    let is_shmem = (eflags & crate::mm::NATIVE_MAP_SHMEM) != 0
                        || name
                            .as_deref()
                            .is_some_and(|n| n.starts_with(b"/memfd:") || n.starts_with(b"/SYSV"))
                        || (blk.shared && ino == 0);
                    let is_file = ino != 0 && !is_shmem;
                    let may_exec = blk.may_exec && (eflags & crate::mm::NATIVE_MAP_NO_EXEC) == 0;
                    let may_write = blk.may_write && (eflags & crate::mm::NATIVE_MAP_NO_WRITE) == 0;
                    out.push(NativeSmapEntry {
                        start: pos,
                        end: sub_end,
                        prot: blk.prot,
                        shared: blk.shared,
                        offset,
                        ino,
                        name,
                        size_kb: sub_len / 1024,
                        rss_kb: scale(blk.rss_kb, sub_len),
                        pss_kb: scale(blk.pss_kb, sub_len),
                        pss_dirty_kb: scale(blk.pss_dirty_kb, sub_len),
                        shared_clean_kb: scale(blk.shared_clean_kb, sub_len),
                        shared_dirty_kb: scale(blk.shared_dirty_kb, sub_len),
                        private_clean_kb: scale(blk.private_clean_kb, sub_len),
                        private_dirty_kb: scale(blk.private_dirty_kb, sub_len),
                        referenced_kb: scale(blk.referenced_kb, sub_len),
                        anonymous_kb: scale(blk.anonymous_kb, sub_len),
                        swap_kb: scale(blk.swap_kb, sub_len),
                        swap_pss_kb: scale(blk.swap_pss_kb, sub_len),
                        locked_kb: scale(blk.locked_kb, sub_len),
                        is_file,
                        is_shmem,
                        may_write,
                        may_exec,
                        growsdown: blk.growsdown || is_stack,
                        locked: blk.locked || blk.locked_kb > 0,
                        dontfork: blk.dontfork,
                        accounted: blk.accounted,
                        noreserve: blk.noreserve,
                        wipeonfork: blk.wipeonfork,
                        dontdump: blk.dontdump,
                        mergeable: blk.mergeable
                            || (mm.memory_merge && !is_file && !is_shmem && !is_vdso_or_vvar),
                        droppable: blk.droppable,
                        sealed: blk.sealed,
                    });
                    pos = sub_end;
                }
            },
        );
    }
    out
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct HostStatusKb {
    vm_lck_kb: u64,
    vm_rss_kb: u64,
    vm_stk_kb: u64,
    vm_swap_kb: u64,
    rss_anon_kb: u64,
    rss_file_kb: u64,
    rss_shmem_kb: u64,
    has_split: bool,
}

fn parse_host_status_kb(raw: &str) -> HostStatusKb {
    let mut st = HostStatusKb::default();
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("VmLck:") {
            st.vm_lck_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("VmRSS:") {
            st.vm_rss_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("VmStk:") {
            st.vm_stk_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("VmSwap:") {
            st.vm_swap_kb = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("RssAnon:") {
            st.rss_anon_kb = parse_kb_field(rest);
            st.has_split = true;
        } else if let Some(rest) = line.strip_prefix("RssFile:") {
            st.rss_file_kb = parse_kb_field(rest);
            st.has_split = true;
        } else if let Some(rest) = line.strip_prefix("RssShmem:") {
            st.rss_shmem_kb = parse_kb_field(rest);
            st.has_split = true;
        }
    }
    st
}

fn parse_smaps_rollup_usage(raw: &str) -> Option<appine_hal::MemoryUsage> {
    let mut pss_anon_kb = None;
    let mut pss_shmem_kb = None;
    let mut swap_pss_kb = None;
    let mut swap_kb = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Pss_Anon:") {
            pss_anon_kb = Some(parse_kb_field(rest));
        } else if let Some(rest) = line.strip_prefix("Pss_Shmem:") {
            pss_shmem_kb = Some(parse_kb_field(rest));
        } else if let Some(rest) = line.strip_prefix("SwapPss:") {
            swap_pss_kb = Some(parse_kb_field(rest));
        } else if let Some(rest) = line.strip_prefix("Swap:") {
            swap_kb = Some(parse_kb_field(rest));
        }
    }
    Some(appine_hal::MemoryUsage {
        anon: pss_anon_kb?.saturating_mul(1024),
        shmem: pss_shmem_kb?.saturating_mul(1024),
        swap: swap_pss_kb.or(swap_kb).unwrap_or(0).saturating_mul(1024),
    })
}

/// Reads O(1) memory counters from the helper's `/proc/<host_pid>/status` (no kernel page-table
/// walk), avoiding multi-millisecond BKL stalls during `/proc/<pid>/{status,stat,statm}` polling
/// and process exit/execve RSS sampling.
fn read_host_status_kb(host_pid: i32) -> Option<HostStatusKb> {
    let raw = std::fs::read_to_string(format!("/proc/{host_pid}/status")).ok()?;
    Some(parse_host_status_kb(&raw))
}

fn rss_split_pages_from_status(st: HostStatusKb) -> (u64, u64, u64) {
    if st.has_split {
        (st.rss_anon_kb / 4, st.rss_file_kb / 4, st.rss_shmem_kb / 4)
    } else {
        (st.vm_rss_kb / 4, 0, 0)
    }
}

/// Computes `(RssAnon, RssFile, RssShmem)` in 4 KiB pages for a native helper process from O(1)
/// `/proc/<host_pid>/status` counters.
pub(crate) fn proc_rss_split_pages(host_pid: i32) -> (u64, u64, u64) {
    read_host_status_kb(host_pid).map_or((0, 0, 0), rss_split_pages_from_status)
}

/// Computes total resident 4 KiB pages for a native helper process from O(1)
/// `/proc/<host_pid>/status` counters (matching `RssAnon + RssFile + RssShmem`).
pub(crate) fn proc_rss_pages(host_pid: i32) -> u64 {
    let (anon, file, shmem) = proc_rss_split_pages(host_pid);
    anon + file + shmem
}

/// Computes swapped 4 KiB pages (`VmSwap`) for a native helper process from O(1)
/// `/proc/<host_pid>/status` counters (works even when `/proc/self/pagemap` is unreadable).
pub(crate) fn proc_swap_pages(host_pid: i32) -> u64 {
    read_host_status_kb(host_pid).map_or(0, |st| st.vm_swap_kb / 4)
}

/// Reads O(1) anonymous + shmem + swap memory usage (bytes) for a native helper process from
/// `/proc/<host_pid>/status`, used as the fast upper bound in root OOM polling.
pub(crate) fn proc_memory_usage(host_pid: i32) -> Option<appine_hal::MemoryUsage> {
    let st = read_host_status_kb(host_pid)?;
    let (anon_kb, shmem_kb) = if st.has_split {
        (st.rss_anon_kb, st.rss_shmem_kb)
    } else {
        (st.vm_rss_kb, 0)
    };
    Some(appine_hal::MemoryUsage {
        anon: anon_kb.saturating_mul(1024),
        shmem: shmem_kb.saturating_mul(1024),
        swap: st.vm_swap_kb.saturating_mul(1024),
    })
}

/// Reads proportional anonymous + shmem + swap memory usage (bytes) for a native helper process
/// from `/proc/<host_pid>/smaps_rollup` (`Pss_Anon`, `Pss_Shmem`, `SwapPss` / `Swap`), so shared
/// `NativeShm`, `ExecMemfdCache`, `wl_shm`, and IPC `memfd`s are deduplicated across the process
/// tree during root OOM accounting.
pub(crate) fn proc_memory_usage_pss(host_pid: i32) -> Option<appine_hal::MemoryUsage> {
    let raw = std::fs::read_to_string(format!("/proc/{host_pid}/smaps_rollup")).ok()?;
    parse_smaps_rollup_usage(&raw)
}

/// Computes total locked guest bytes (`VmLck`, `RLIMIT_MEMLOCK`) for a native helper process,
/// using O(1) `/proc/<host_pid>/status` when `mlockall` has not locked helper mappings `>= 256 GiB`
/// and falling back to `/proc/<host_pid>/smaps` only when `native_all_locked` is active with
/// non-zero host `VmLck`.
pub(crate) fn proc_locked_bytes(host_pid: i32, mm: &crate::mm::Mm) -> u64 {
    let Some(st) = read_host_status_kb(host_pid) else {
        return 0;
    };
    if st.vm_lck_kb == 0 {
        return if mm.native_all_locked {
            proc_maps_size(host_pid)
        } else {
            0
        };
    }
    if !mm.native_all_locked {
        return st.vm_lck_kb.saturating_mul(1024);
    }
    let host_locked: u64 = parse_proc_smaps(host_pid, mm)
        .into_iter()
        .filter(|e| e.locked)
        .map(|e| e.end.saturating_sub(e.start))
        .sum();
    if host_locked > 0 {
        host_locked
    } else {
        proc_maps_size(host_pid)
    }
}

fn parse_proc_maps_size(raw: &str, host_page: u64) -> u64 {
    let stub_start = SIGRET_STUB_VA;
    let stub_end = SIGRET_STUB_VA.saturating_add(host_page);
    let mut total = 0u64;
    for line in raw.lines() {
        let Some((start, end)) = line
            .split_whitespace()
            .next()
            .and_then(parse_guest_maps_range)
        else {
            continue;
        };
        excise_stub_page(start, end, stub_start, stub_end, |lo, hi| {
            total = total.saturating_add(hi.saturating_sub(lo));
        });
    }
    total
}

/// Computes total guest virtual mapping size (`< GUEST_VA_LIMIT`, excising `SIGRET_STUB_VA`) in
/// bytes from `/proc/<host_pid>/maps` without triggering a kernel page-table walk.
pub(crate) fn proc_maps_size(host_pid: i32) -> u64 {
    let Ok(raw) = std::fs::read_to_string(format!("/proc/{host_pid}/maps")) else {
        return 0;
    };
    parse_proc_maps_size(&raw, host_page_size())
}

fn parse_proc_maps_vm_layout(
    raw: &str,
    mm: &crate::mm::Mm,
    host_page: u64,
    host_vm_stk_kb: u64,
) -> (u64, u64, u64, u64) {
    let stub_start = SIGRET_STUB_VA;
    let stub_end = SIGRET_STUB_VA.saturating_add(host_page);
    let mut size = 0u64;
    let mut data = 0u64;
    let mut stack = 0u64;
    let mut exec = 0u64;
    let mut host_high_stack = 0u64;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(range), Some(perms)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Some((start, end)) = parse_maps_range_raw(range) else {
            continue;
        };
        if start >= GUEST_VA_LIMIT {
            // The helper's own initial host stack (>= 256 GiB) is the only host VM_GROWSDOWN VMA
            // outside guest VA; subtract it from host `VmStk` to isolate guest `MAP_GROWSDOWN` VMAs.
            if parts.nth(3) == Some("[stack]") {
                host_high_stack = host_high_stack.saturating_add(end - start);
            }
            continue;
        }
        if end > GUEST_VA_LIMIT {
            continue;
        }
        let (prot, shared) = parse_perms(perms);
        excise_stub_page(start, end, stub_start, stub_end, |seg_start, seg_end| {
            let mut pos = seg_start;
            while pos < seg_end {
                let (sub_end, is_stack) =
                    if let Some((_, entry)) = mm.native_label_for(pos, seg_end) {
                        (
                            seg_end.min(entry.end),
                            entry.name.as_deref() == Some(b"[stack]"),
                        )
                    } else {
                        let next = mm
                            .native_next_map_after(pos)
                            .map_or(seg_end, |n| n.min(seg_end));
                        (next, false)
                    };
                let len = sub_end.saturating_sub(pos);
                size = size.saturating_add(len);
                if is_stack {
                    stack = stack.saturating_add(len);
                } else if prot & appine_engine::prot::EXEC != 0
                    && prot & appine_engine::prot::WRITE == 0
                {
                    exec = exec.saturating_add(len);
                } else if prot & appine_engine::prot::WRITE != 0 && !shared {
                    data = data.saturating_add(len);
                }
                pos = sub_end;
            }
        });
    }
    // Guest main `[stack]` is mapped without host `MAP_GROWSDOWN`, so `host_vm_stk_kb * 1024 -
    // host_high_stack` equals the exact byte size of guest `MAP_GROWSDOWN` mappings in O(1).
    let guest_growsdown = host_vm_stk_kb
        .saturating_mul(1024)
        .saturating_sub(host_high_stack);
    stack = stack.saturating_add(guest_growsdown);
    data = data.saturating_sub(guest_growsdown);
    (size, data, stack, exec)
}

/// Computes `(size, data, stack, exec)` in bytes in a single pass over `/proc/<host_pid>/maps`
/// plus O(1) `/proc/<host_pid>/status` `VmStk` (zero kernel page-table walk), matching
/// `pseudo::vm_layout` for `/proc/<pid>/{status,statm}`.
pub(crate) fn proc_maps_vm_layout(host_pid: i32, mm: &crate::mm::Mm) -> (u64, u64, u64, u64) {
    let Ok(raw) = std::fs::read_to_string(format!("/proc/{host_pid}/maps")) else {
        return (0, 0, 0, 0);
    };
    let host_vm_stk_kb = read_host_status_kb(host_pid).map_or(0, |st| st.vm_stk_kb);
    parse_proc_maps_vm_layout(&raw, mm, host_page_size(), host_vm_stk_kb)
}

/// Computes total proportional resident memory (`Pss`, in 4 KiB pages) strictly across guest
/// mappings `< GUEST_VA_LIMIT`, used by multi-process cgroup `Usage` accounting so shared/CoW
/// pages across sibling processes are not double-counted.
pub(crate) fn proc_pss_pages(host_pid: i32, mm: &crate::mm::Mm) -> u64 {
    let pss_kb: u64 = parse_proc_smaps(host_pid, mm)
        .into_iter()
        .map(|e| e.pss_kb)
        .sum();
    pss_kb / 4
}

const SMAPS_ZERO_FIELDS: [&str; 7] = [
    "KSM:",
    "LazyFree:",
    "AnonHugePages:",
    "ShmemPmdMapped:",
    "FilePmdMapped:",
    "Shared_Hugetlb:",
    "Private_Hugetlb:",
];

fn write_smaps_kv(out: &mut String, label: &str, kb: u64) {
    use std::fmt::Write;
    let w = 24 - label.len().max(16);
    let _ = writeln!(out, "{label:<16}{kb:>w$} kB");
}

#[derive(Default)]
struct SmapsTotals {
    rss: u64,
    pss: u64,
    pss_dirty: u64,
    pss_anon: u64,
    pss_file: u64,
    pss_shmem: u64,
    sh_clean: u64,
    sh_dirty: u64,
    pr_clean: u64,
    pr_dirty: u64,
    referenced: u64,
    anonymous: u64,
    swap: u64,
    swap_pss: u64,
    locked: u64,
}

impl SmapsTotals {
    fn add(&mut self, e: &NativeSmapEntry) {
        self.rss += e.rss_kb;
        self.pss += e.pss_kb;
        self.pss_dirty += e.pss_dirty_kb;
        if e.is_shmem {
            self.pss_shmem += e.pss_kb;
        } else if e.is_file {
            let a = e.anonymous_kb.min(e.pss_kb);
            self.pss_anon += a;
            self.pss_file += e.pss_kb.saturating_sub(a);
        } else {
            self.pss_anon += e.pss_kb;
        }
        self.sh_clean += e.shared_clean_kb;
        self.sh_dirty += e.shared_dirty_kb;
        self.pr_clean += e.private_clean_kb;
        self.pr_dirty += e.private_dirty_kb;
        self.referenced += e.referenced_kb;
        self.anonymous += e.anonymous_kb;
        self.swap += e.swap_kb;
        self.swap_pss += e.swap_pss_kb;
        self.locked += e.locked_kb;
    }
}

/// Formats `/proc/<pid>/smaps` or `/proc/<pid>/smaps_rollup` for a native helper process.
pub(crate) fn read_proc_smaps(
    vfs: &crate::vfs::Vfs,
    host_pid: i32,
    mm: &crate::mm::Mm,
    rollup: bool,
) -> String {
    use std::fmt::Write;
    let entries = parse_proc_smaps(host_pid, mm);
    let mut s = String::new();
    let mut tot = SmapsTotals::default();
    let host_kb = host_page_size() / 1024;

    for e in &entries {
        tot.add(e);
        if rollup {
            continue;
        }
        let perms_buf = format_vma_perms(e.prot, e.shared);
        let perms = std::str::from_utf8(&perms_buf).unwrap_or("----");
        write_native_vma_header(
            &mut s,
            (e.start, e.end),
            perms,
            e.offset,
            e.ino,
            e.name.as_deref(),
            Some(vfs),
        );
        write_smaps_kv(&mut s, "Size:", e.size_kb);
        write_smaps_kv(&mut s, "KernelPageSize:", host_kb);
        write_smaps_kv(&mut s, "MMUPageSize:", host_kb);
        write_smaps_kv(&mut s, "Rss:", e.rss_kb);
        write_smaps_kv(&mut s, "Pss:", e.pss_kb);
        write_smaps_kv(&mut s, "Pss_Dirty:", e.pss_dirty_kb);
        write_smaps_kv(&mut s, "Shared_Clean:", e.shared_clean_kb);
        write_smaps_kv(&mut s, "Shared_Dirty:", e.shared_dirty_kb);
        write_smaps_kv(&mut s, "Private_Clean:", e.private_clean_kb);
        write_smaps_kv(&mut s, "Private_Dirty:", e.private_dirty_kb);
        write_smaps_kv(&mut s, "Referenced:", e.referenced_kb);
        write_smaps_kv(&mut s, "Anonymous:", e.anonymous_kb);
        for label in SMAPS_ZERO_FIELDS {
            write_smaps_kv(&mut s, label, 0);
        }
        write_smaps_kv(&mut s, "Swap:", e.swap_kb);
        write_smaps_kv(&mut s, "SwapPss:", e.swap_pss_kb);
        write_smaps_kv(&mut s, "Locked:", e.locked_kb);
        let _ = writeln!(s, "THPeligible:    0");
        let flags = [
            (e.prot & appine_engine::prot::READ != 0, "rd"),
            (e.prot & appine_engine::prot::WRITE != 0, "wr"),
            (e.prot & appine_engine::prot::EXEC != 0, "ex"),
            (e.shared, "sh"),
            (true, "mr"),
            (e.may_write, "mw"),
            (e.may_exec, "me"),
            (e.shared, "ms"),
            (e.growsdown, "gd"),
            (e.locked, "lo"),
            (e.dontfork, "dc"),
            (e.accounted, "ac"),
            (e.noreserve, "nr"),
            (e.wipeonfork, "wf"),
            (e.dontdump, "dd"),
            (e.mergeable, "mg"),
            (e.droppable, "dp"),
            (e.sealed, "sl"),
        ];
        s.push_str("VmFlags: ");
        for (on, name) in flags {
            if on {
                s.push_str(name);
                s.push(' ');
            }
        }
        s.push('\n');
    }

    if rollup && let (Some(first), Some(last)) = (entries.first(), entries.last()) {
        let line = format!(
            "{:08x}-{:08x} ---p 00000000 00:00 0 ",
            first.start, last.end
        );
        let _ = writeln!(s, "{line:<73}[rollup]");
        write_smaps_kv(&mut s, "Rss:", tot.rss);
        write_smaps_kv(&mut s, "Pss:", tot.pss);
        write_smaps_kv(&mut s, "Pss_Dirty:", tot.pss_dirty);
        write_smaps_kv(&mut s, "Pss_Anon:", tot.pss_anon);
        write_smaps_kv(&mut s, "Pss_File:", tot.pss_file);
        write_smaps_kv(&mut s, "Pss_Shmem:", tot.pss_shmem);
        write_smaps_kv(&mut s, "Shared_Clean:", tot.sh_clean);
        write_smaps_kv(&mut s, "Shared_Dirty:", tot.sh_dirty);
        write_smaps_kv(&mut s, "Private_Clean:", tot.pr_clean);
        write_smaps_kv(&mut s, "Private_Dirty:", tot.pr_dirty);
        write_smaps_kv(&mut s, "Referenced:", tot.referenced);
        write_smaps_kv(&mut s, "Anonymous:", tot.anonymous);
        for label in SMAPS_ZERO_FIELDS {
            write_smaps_kv(&mut s, label, 0);
        }
        write_smaps_kv(&mut s, "Swap:", tot.swap);
        write_smaps_kv(&mut s, "SwapPss:", tot.swap_pss);
        write_smaps_kv(&mut s, "Locked:", tot.locked);
    }
    s
}

/// Returns guest VMA intervals intersecting `[start, end)` from `/proc/<host_pid>/maps`.
pub(crate) fn proc_maps_ranges(host_pid: i32, start: u64, end: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let clamped_end = end.min(GUEST_VA_LIMIT);
    if start >= clamped_end {
        return out;
    }
    let Ok(raw) = std::fs::read_to_string(format!("/proc/{host_pid}/maps")) else {
        return out;
    };
    let stub_start = SIGRET_STUB_VA;
    let stub_end = SIGRET_STUB_VA.saturating_add(host_page_size());
    for line in raw.lines() {
        let Some((s, e)) = line
            .split_whitespace()
            .next()
            .and_then(parse_guest_maps_range)
        else {
            continue;
        };
        excise_stub_page(s, e, stub_start, stub_end, |lo, hi| {
            let a = lo.max(start);
            let b = hi.min(clamped_end);
            if a < b {
                out.push((a, b));
            }
        });
    }
    out
}

/// Reads `/proc/<host_pid>/pagemap` for `pages` guest 4 KiB pages starting at `addr`, zeroing
/// entries at or above `GUEST_VA_LIMIT` (and `SIGRET_STUB_VA`) and clearing PFN bits `[0..55]`.
pub(crate) fn read_proc_pagemap(host_pid: i32, addr: u64, pages: usize) -> Vec<u64> {
    let mut out = vec![0u64; pages];
    if pages == 0 || addr >= GUEST_VA_LIMIT {
        return out;
    }
    let Ok(file) = std::fs::File::open(format!("/proc/{host_pid}/pagemap")) else {
        return out;
    };
    let host_page = host_page_size();
    let stub_start = SIGRET_STUB_VA;
    let stub_end = SIGRET_STUB_VA.saturating_add(host_page);
    let max_pages = ((GUEST_VA_LIMIT - addr) / PAGE_SIZE).min(pages as u64) as usize;
    let first_hpage = addr / host_page;
    let last_hpage = (addr + (max_pages as u64) * PAGE_SIZE - 1) / host_page;
    let hcount = (last_hpage - first_hpage + 1) as usize;
    let mut raw = vec![0u8; hcount * 8];
    let off = first_hpage.saturating_mul(8);
    let mut done = 0usize;
    while done < raw.len() {
        match appine_hal::pread(file.as_raw_fd(), &mut raw[done..], off + done as u64) {
            Ok(0) | Err(_) => break,
            Ok(n) => done += n,
        }
    }
    const PFN_MASK: u64 = (1u64 << 55) - 1;
    for (i, slot) in out.iter_mut().enumerate().take(max_pages) {
        let va = addr + (i as u64) * PAGE_SIZE;
        if va >= stub_start && va < stub_end {
            continue;
        }
        let hidx = ((va / host_page) - first_hpage) as usize;
        let byte_off = hidx * 8;
        if byte_off + 8 <= done {
            let entry = u64::from_le_bytes(raw[byte_off..byte_off + 8].try_into().unwrap());
            *slot = entry & !PFN_MASK;
        }
    }
    out
}

/// Reaps private non-executable guest memory of a dying native helper via `process_madvise`
/// (`MADV_DONTNEED`) so `process_mrelease(2)` frees RSS while preserving `/proc/<pid>/maps`.
pub(crate) fn release_proc_memory(host_pid: i32) {
    let Ok(raw) = std::fs::read_to_string(format!("/proc/{host_pid}/maps")) else {
        return;
    };
    let mut iovs: Vec<libc::iovec> = Vec::new();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(range), Some(perms)) = (parts.next(), parts.next()) else {
            continue;
        };
        let b = perms.as_bytes();
        // Skip shared, executable, or PROT_NONE mappings (matching Mm::release / __oom_reap_task_mm).
        if b.get(3) == Some(&b's') || b.get(2) == Some(&b'x') || b.get(0..3) == Some(b"---") {
            continue;
        }
        let Some((s, e)) = parse_guest_maps_range(range) else {
            continue;
        };
        iovs.push(libc::iovec {
            iov_base: s as usize as *mut libc::c_void,
            iov_len: (e - s) as usize,
        });
    }
    if iovs.is_empty() {
        return;
    }
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, host_pid, 0u32) };
    if pidfd < 0 {
        return;
    }
    const SYS_PROCESS_MADVISE: libc::c_long = 440;
    for chunk in iovs.chunks(1024) {
        unsafe {
            libc::syscall(
                SYS_PROCESS_MADVISE,
                pidfd as libc::c_int,
                chunk.as_ptr(),
                chunk.len(),
                libc::MADV_DONTNEED,
                0u32,
            );
        }
    }
    unsafe {
        libc::close(pidfd as libc::c_int);
    }
}

/// Tests whether any guest VMA (`< GUEST_VA_LIMIT`, excluding the helper's internal
/// `SIGRET_STUB_VA` page) in `/proc/<host_pid>/maps` satisfies `pred(start, end)`.
pub(crate) fn proc_maps_has_vma(host_pid: i32, mut pred: impl FnMut(u64, u64) -> bool) -> bool {
    let Ok(raw) = std::fs::read_to_string(format!("/proc/{host_pid}/maps")) else {
        return false;
    };
    let stub_start = SIGRET_STUB_VA;
    let stub_end = SIGRET_STUB_VA.saturating_add(host_page_size());
    let mut found = false;
    for line in raw.lines() {
        let Some((start, end)) = line
            .split_whitespace()
            .next()
            .and_then(parse_guest_maps_range)
        else {
            continue;
        };
        excise_stub_page(start, end, stub_start, stub_end, |lo, hi| {
            if !found && pred(lo, hi) {
                found = true;
            }
        });
        if found {
            return true;
        }
    }
    false
}

/// Formats `/proc/<pid>/maps` for a native helper process by reading the host kernel's live
/// `/proc/<host_pid>/maps`, keeping strictly guest VMAs (`< GUEST_VA_LIMIT`), hiding helper
/// stubs, and overlaying Appine guest paths/inodes (including ` (deleted)` suffixes) from `mm`.
pub(crate) fn read_proc_maps(vfs: &crate::vfs::Vfs, host_pid: i32, mm: &crate::mm::Mm) -> String {
    let raw = std::fs::read_to_string(format!("/proc/{host_pid}/maps")).unwrap_or_default();
    filter_and_overlay_proc_maps_with(&raw, mm, host_page_size(), Some(vfs))
}

#[cfg(test)]
fn filter_and_overlay_proc_maps(raw: &str, mm: &crate::mm::Mm, host_page: u64) -> String {
    filter_and_overlay_proc_maps_with(raw, mm, host_page, None)
}

fn filter_and_overlay_proc_maps_with(
    raw: &str,
    mm: &crate::mm::Mm,
    host_page: u64,
    vfs: Option<&crate::vfs::Vfs>,
) -> String {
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
        let Some((start, end)) = parse_guest_maps_range(range) else {
            continue;
        };
        // Excise the internal rt_sigreturn stub even if the host kernel merged it with an
        // adjacent guest r-xp VMA.
        excise_stub_page(start, end, stub_start, stub_end, |seg_start, seg_end| {
            let mut cur = seg_start;
            while cur < seg_end {
                if let Some(lbl) = coalesced_native_label(mm, cur, seg_end) {
                    write_native_vma_header(
                        &mut out,
                        (cur, lbl.end),
                        perms,
                        lbl.offset,
                        lbl.ino,
                        lbl.name,
                        vfs,
                    );
                    cur = lbl.end;
                } else {
                    let sub_end = mm
                        .native_next_map_after(cur)
                        .map_or(seg_end, |next| next.min(seg_end));
                    // Mask host file offset/dev/ino on unlabeled mappings so host filesystem or
                    // memfd metadata never leaks into guest `/proc/<pid>/maps`. Shared anonymous
                    // mappings are labeled `/dev/zero (deleted)` as on Linux.
                    write_native_vma_header(&mut out, (cur, sub_end), perms, 0, 0, None, None);
                    cur = sub_end;
                }
            }
        });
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
        assert!(fast_svc_enabled_with_host(&[], b"/usr/bin/node", None));
        assert!(!fast_svc_enabled_with_host(
            &[b"APPINE_NATIVE_FAST_SVC=0".to_vec()],
            b"/usr/bin/node",
            None
        ));
        assert!(fast_svc_enabled_with_host(
            &[b"APPINE_NATIVE_FAST_SVC=1".to_vec()],
            b"/usr/bin/node",
            Some(b"0")
        ));
        // Guest binary translators disable Fast-SVC even when the env toggle is on.
        for translator in [
            b"/usr/bin/valgrind".as_slice(),
            b"/usr/libexec/valgrind/memcheck-arm64-linux",
            b"/usr/libexec/valgrind/helgrind-arm64-linux",
            b"/usr/bin/qemu-aarch64-static",
        ] {
            assert!(
                !fast_svc_enabled_with_host(&[], translator, None),
                "expected Fast-SVC disabled for {}",
                String::from_utf8_lossy(translator)
            );
            assert!(
                !fast_svc_enabled_with_host(
                    &[b"APPINE_NATIVE_FAST_SVC=1".to_vec()],
                    translator,
                    None
                ),
                "expected Fast-SVC disabled for {} even with explicit env=1",
                String::from_utf8_lossy(translator)
            );
        }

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
        // Verify sorted / non-duplicate / non-overlapping table invariants required by binary_search.
        for (name, table) in [
            ("ALWAYS_DBT_EXACT", ALWAYS_DBT_EXACT),
            ("ALWAYS_DBT_PREFIXES", ALWAYS_DBT_PREFIXES),
            ("CONSTRAINED_ONLY_DBT_EXACT", CONSTRAINED_ONLY_DBT_EXACT),
        ] {
            for pair in table.windows(2) {
                assert!(
                    pair[0] < pair[1],
                    "{name} must be strictly byte-sorted without duplicates: {:?} >= {:?}",
                    String::from_utf8_lossy(pair[0]),
                    String::from_utf8_lossy(pair[1]),
                );
            }
        }
        for &entry in ALWAYS_DBT_EXACT {
            assert!(
                !ALWAYS_DBT_PREFIXES.iter().any(|p| entry.starts_with(p)),
                "ALWAYS_DBT_EXACT entry {:?} is already covered by ALWAYS_DBT_PREFIXES",
                String::from_utf8_lossy(entry),
            );
            assert!(
                CONSTRAINED_ONLY_DBT_EXACT.binary_search(&entry).is_err(),
                "entry {:?} must not appear in both ALWAYS_DBT_EXACT and CONSTRAINED_ONLY_DBT_EXACT",
                String::from_utf8_lossy(entry),
            );
        }
        for &entry in CONSTRAINED_ONLY_DBT_EXACT {
            assert!(
                !ALWAYS_DBT_PREFIXES.iter().any(|p| entry.starts_with(p)),
                "CONSTRAINED_ONLY_DBT_EXACT entry {:?} is shadowed by ALWAYS_DBT_PREFIXES",
                String::from_utf8_lossy(entry),
            );
        }

        // Pool-constraint predicate: 0 is unlimited; 1..=32 is constrained; > 32 is unrestricted.
        assert!(!is_constrained_proc_cap(0));
        assert!(is_constrained_proc_cap(1));
        assert!(is_constrained_proc_cap(ANDROID_PHANTOM_MAX_NATIVE_PROCS));
        assert!(is_constrained_proc_cap(CONSTRAINED_POOL_MAX_PROCS));
        assert!(!is_constrained_proc_cap(CONSTRAINED_POOL_MAX_PROCS + 1));
        assert!(!is_constrained_proc_cap(UNRESTRICTED_MAX_NATIVE_PROCS));

        // Tier 1 (AlwaysDbt): kept in DBT regardless of pool cap.
        for always_dbt in [
            b"".as_slice(),
            b"/",
            b"/bin/sh",
            b"/usr/bin/bash",
            b"/bin/dash",
            b"/bin/busybox",
            b"/usr/bin/coreutils",
            b"/usr/bin/env",
            b"/bin/true",
            b"/bin/false",
            b"/usr/bin/dirname",
            b"/usr/bin/basename",
            b"/usr/bin/cat",
            b"/usr/bin/pkg-config",
            b"/usr/bin/getconf",
            b"/usr/bin/stdbuf",
            b"/usr/bin/setpriv",
            b"/usr/bin/newuidmap",
            b"/usr/bin/s6-supervise",
            b"/usr/bin/dbus-daemon",
            b"/lib/systemd/systemd-journald",
            b"/usr/bin/containerd-shim-runc-v2",
            b"/usr/bin/tini",
            b"/usr/bin/rootlesskit",
            b"/usr/sbin/iptables",
            b"/usr/bin/wireplumber",
            b"/usr/bin/kded6",
            b"/usr/libexec/DiscoverNotifier",
            b"/usr/libexec/gcr-ssh-agent",
            b"/usr/bin/wl-copy",
            b"/usr/bin/dunst",
            b"/usr/libexec/xdg-desktop-portal-kde",
            b"/usr/libexec/at-spi-bus-launcher",
            b"/usr/libexec/at-spi2-registryd",
            b"/usr/libexec/gsd-power",
            b"/usr/libexec/evolution-source-registry",
            b"/usr/bin/ibus-daemon",
            b"/usr/bin/xfconfd",
            b"/usr/libexec/udisks2/udisksd",
            b"/usr/libexec/geoclue",
            b"/usr/libexec/geoclue-2.0/demos/agent",
            b"/usr/bin/fusermount",
            b"/usr/bin/fusermount3",
        ] {
            let class = classify_auto_exec(always_dbt);
            assert_eq!(
                class,
                AutoExecClass::AlwaysDbt,
                "expected AlwaysDbt for {}",
                String::from_utf8_lossy(always_dbt)
            );
            assert!(!class.permits_native(ANDROID_PHANTOM_MAX_NATIVE_PROCS));
            assert!(!class.permits_native(UNRESTRICTED_MAX_NATIVE_PROCS));
            assert!(!class.permits_native(0));
        }

        // Tier 2 (ConstrainedOnlyDbt): kept in DBT only under constrained pools (cap <= 32),
        // admitted to Tier 3 native execution when unrestricted.
        for constrained_only in [
            b"/usr/bin/pipewire".as_slice(),
            b"/usr/bin/pipewire-pulse",
            b"/usr/bin/pulseaudio",
            b"/usr/bin/dockerd",
            b"/usr/bin/containerd",
            b"/usr/bin/podman",
            b"/usr/sbin/sshd",
            b"/usr/lib/openssh/sftp-server",
        ] {
            let class = classify_auto_exec(constrained_only);
            assert_eq!(
                class,
                AutoExecClass::ConstrainedOnlyDbt,
                "expected ConstrainedOnlyDbt for {}",
                String::from_utf8_lossy(constrained_only)
            );
            assert!(!class.permits_native(ANDROID_PHANTOM_MAX_NATIVE_PROCS));
            assert!(!class.permits_native(CONSTRAINED_POOL_MAX_PROCS));
            assert!(class.permits_native(CONSTRAINED_POOL_MAX_PROCS + 1));
            assert!(class.permits_native(UNRESTRICTED_MAX_NATIVE_PROCS));
            assert!(class.permits_native(0));
        }

        // Native workloads: compilers, runtimes, benchmarks, and GUI/Wayland/Vulkan/KDE apps.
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
            let class = classify_auto_exec(native);
            assert_eq!(
                class,
                AutoExecClass::Native,
                "expected Native for {}",
                String::from_utf8_lossy(native)
            );
            assert!(class.permits_native(ANDROID_PHANTOM_MAX_NATIVE_PROCS));
            assert!(class.permits_native(UNRESTRICTED_MAX_NATIVE_PROCS));
            assert!(class.permits_native(0));
        }
    }

    #[test]
    fn max_native_procs_parsing() {
        // Max procs default is platform-specific (16 on stock Android 12+, 2048 when unrestricted
        // or on non-Android Linux), 0 means unlimited, last-entry-wins, strips trailing NUL.
        assert_eq!(
            max_native_procs_with_host(&[], None),
            default_max_native_procs()
        );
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
    fn android_phantom_killer_detection_and_default_cap() {
        let cap_for = |sdk, sys, persist| {
            default_max_native_procs_for(!android_phantom_killer_disabled_from(sdk, sys, persist))
        };
        // Android 11 (API 30) predates Phantom Process Killer.
        assert!(android_phantom_killer_disabled_from(Some(30), None, None));
        assert_eq!(cap_for(Some(30), None, None), UNRESTRICTED_MAX_NATIVE_PROCS);
        // Invalid/zero or missing SDK fails closed on stock properties.
        assert!(!android_phantom_killer_disabled_from(Some(0), None, None));
        assert!(!android_phantom_killer_disabled_from(None, None, None));
        // Stock Android 12+ (API 31..37): empty or "true" stays capped at 16.
        assert_eq!(
            cap_for(Some(31), None, None),
            ANDROID_PHANTOM_MAX_NATIVE_PROCS
        );
        assert_eq!(
            cap_for(Some(37), None, Some(b"true")),
            ANDROID_PHANTOM_MAX_NATIVE_PROCS
        );
        assert_eq!(
            cap_for(Some(37), None, Some(b"0")),
            ANDROID_PHANTOM_MAX_NATIVE_PROCS
        );
        // Developer Options "Disable child process restrictions" writes persist=false.
        assert_eq!(
            cap_for(Some(37), None, Some(b"false")),
            UNRESTRICTED_MAX_NATIVE_PROCS
        );
        assert_eq!(
            cap_for(Some(34), Some(b"  "), Some(b"FALSE\0")),
            UNRESTRICTED_MAX_NATIVE_PROCS
        );
        // Transient sys.fflag.override takes precedence over persist.sys.fflag.override.
        assert_eq!(
            cap_for(Some(37), Some(b"true"), Some(b"false")),
            ANDROID_PHANTOM_MAX_NATIVE_PROCS
        );
        assert_eq!(
            cap_for(Some(37), Some(b"false"), Some(b"true")),
            UNRESTRICTED_MAX_NATIVE_PROCS
        );
        // Burst ceiling only clamps when Android phantom restrictions are active.
        assert_eq!(fork_burst_cap_with_ceiling(16, true), 26);
        assert_eq!(fork_burst_cap_with_ceiling(20, true), 26);
        assert_eq!(fork_burst_cap_with_ceiling(20, false), 30);
        assert_eq!(
            fork_burst_cap_with_ceiling(UNRESTRICTED_MAX_NATIVE_PROCS, false),
            UNRESTRICTED_MAX_NATIVE_PROCS + 10
        );
    }

    #[test]
    fn proc_reservation_enforces_cap_and_releases_on_drop() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let base = ACTIVE_PROCS.load(Ordering::Acquire);
        let cap = base + 2;
        let r1 = ProcReservation::try_acquire(Some(cap)).expect("slot 1");
        let r2 = ProcReservation::try_acquire(Some(cap)).expect("slot 2");
        assert!(
            ProcReservation::try_acquire(Some(cap)).is_none(),
            "3rd acquisition must gracefully fall back to DBT when cap reached"
        );
        // Unlimited cap=0 still succeeds
        let r_unlim = ProcReservation::try_acquire(Some(0)).expect("unlimited");
        drop(r_unlim);
        drop(r1);
        let r3 = ProcReservation::try_acquire(Some(cap)).expect("slot freed after drop");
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
        let res = ProcReservation::try_acquire(Some(0)).unwrap();
        let proc = NativeProc::new_with_reservation(0, false, None, shm, pair.0, true, res);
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
    fn proc_status_and_maps_accounting_fast_paths() {
        let split_status = "\
Name:\tdemo\n\
VmLck:\t      64 kB\n\
VmRSS:\t     400 kB\n\
VmStk:\t     148 kB\n\
RssAnon:\t     240 kB\n\
RssFile:\t     120 kB\n\
RssShmem:\t      40 kB\n";
        let st = parse_host_status_kb(split_status);
        assert_eq!(st.vm_lck_kb, 64);
        assert_eq!(st.vm_stk_kb, 148);
        assert_eq!(rss_split_pages_from_status(st), (60, 30, 10));

        let legacy_status = "VmRSS:\t     128 kB\n";
        let st_legacy = parse_host_status_kb(legacy_status);
        assert!(!st_legacy.has_split);
        assert_eq!(rss_split_pages_from_status(st_legacy), (32, 0, 0));

        let mut mm = crate::mm::Mm::new();
        mm.set_native(12345);
        mm.native_record_map(
            0x3ffe800000,
            0x800000,
            0,
            Some(b"[stack]".to_vec()),
            0,
            None,
        );
        let fake_maps = "\
0400000000-0400010000 r-xp 00000000 00:00 0 \n\
0500000000-0500020000 rw-p 00000000 00:00 0 \n\
0600000000-0600010000 rw-s 00000000 00:00 0 \n\
3ffe800000-3fff000000 rw-p 00000000 00:00 0 \n\
3ff7ff0000-3ff8008000 r-xp 00000000 00:00 0 \n\
55a0000000-55a0010000 r-xp 00000000 fd:00 555 /data/app/libappine_native_guest.so\n\
7ffffde000-7ffffff000 rw-p 00000000 00:00 0                                  [stack]\n";

        // 16 KiB host page excises [3ff8000000, 3ff8004000) from the 96 KiB merged RX VMA -> 80 KiB.
        // Host high [stack] is 0x21000 (132 KiB); host VmStk is 148 KiB -> 16 KiB guest MAP_GROWSDOWN.
        let expected_exec = 0x10000 + (0x18000 - 0x4000);
        let expected_growsdown = 16 * 1024;
        let expected_data = 0x20000 - expected_growsdown;
        let expected_stack = 0x800000 + expected_growsdown;
        let expected_shared = 0x10000;
        let expected_size = expected_exec + 0x20000 + 0x800000 + expected_shared;

        assert_eq!(parse_proc_maps_size(fake_maps, 16384), expected_size);
        assert_eq!(
            parse_proc_maps_vm_layout(fake_maps, &mm, 16384, 148),
            (expected_size, expected_data, expected_stack, expected_exec)
        );
    }

    #[test]
    fn proc_maps_coalesces_adjacent_native_labels_and_detects_growsdown_write_target() {
        let mut mm = crate::mm::Mm::new();
        mm.set_native(12345);
        // Simulate a 3-page private file mapping whose middle page was mremapped out and back
        // (leaving 3 separate NativeMapEntry spans under one host-coalesced VMA).
        mm.native_record_map_seq(0x100000, 0x1000, 0x0, Some(b"/tmp/f".to_vec()), 77, None, 1);
        mm.native_record_map_seq(
            0x101000,
            0x1000,
            0x1000,
            Some(b"/tmp/f".to_vec()),
            77,
            None,
            2,
        );
        mm.native_record_map_seq(
            0x102000,
            0x1000,
            0x2000,
            Some(b"/tmp/f".to_vec()),
            77,
            None,
            1,
        );

        let merged_host = "00100000-00103000 rw-p 00000000 08:01 77 /tmp/f\n";
        let rendered = filter_and_overlay_proc_maps(merged_host, &mm, 4096);
        assert_eq!(rendered.lines().count(), 1);
        assert!(rendered.starts_with("00100000-00103000 rw-p 00000000 08:01 77 "));
        assert!(rendered.contains("/tmp/f"));

        // Non-contiguous file offset must stay split.
        mm.native_record_map_seq(
            0x101000,
            0x1000,
            0x9000,
            Some(b"/tmp/f".to_vec()),
            77,
            None,
            3,
        );
        let split_rendered = filter_and_overlay_proc_maps(merged_host, &mm, 4096);
        assert_eq!(split_rendered.lines().count(), 3);

        // Growsdown write-expansion detector: true only for unmapped addresses directly below a
        // writable VM_GROWSDOWN (`gd`) VMA, never for mapped RO/PROT_NONE or non-growsdown VMAs.
        let maps = "\
00200000-00201000 r--p 00000000 00:00 0 \n\
00202000-00204000 rw-p 00000000 00:00 0 \n\
00206000-00207000 r--p 00000000 00:00 0 \n\
00209000-0020a000 rw-p 00000000 00:00 0 \n";
        let smaps = "\
00200000-00201000 r--p 00000000 00:00 0 \n\
VmFlags: rd mr mw me\n\
00202000-00204000 rw-p 00000000 00:00 0 \n\
VmFlags: rd wr mr mw me gd ac\n\
00206000-00207000 r--p 00000000 00:00 0 \n\
VmFlags: rd mr mw me gd\n\
00209000-0020a000 rw-p 00000000 00:00 0 \n\
VmFlags: rd wr mr mw me ac\n";
        // Mapped RO page must never trigger expansion.
        assert!(!next_vma_is_writable_growsdown(maps, smaps, 0x200500));
        // Unmapped page directly below writable `gd` VMA triggers expansion.
        assert!(next_vma_is_writable_growsdown(maps, smaps, 0x201000));
        // Unmapped page below RO `gd` VMA must not trigger expansion.
        assert!(!next_vma_is_writable_growsdown(maps, smaps, 0x205000));
        // Unmapped page below normal non-`gd` RW VMA must not trigger expansion.
        assert!(!next_vma_is_writable_growsdown(maps, smaps, 0x208000));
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
        let auto_constrained_env = [
            b"APPINE_NATIVE_EXEC=auto".to_vec(),
            b"APPINE_NATIVE_MAX_PROCS=16".to_vec(),
        ];
        assert!(
            reserve_for_exec(
                Tier::Native,
                Some(&helper),
                &auto_constrained_env,
                b"/bin/busybox",
                None
            )
            .is_none()
        );
        // Constrained-only services stay in DBT at cap=16, but run natively when unrestricted.
        assert!(
            reserve_for_exec(
                Tier::Native,
                Some(&helper),
                &auto_constrained_env,
                b"/usr/bin/pipewire",
                None
            )
            .is_none()
        );
        let auto_unrestricted_env = [
            b"APPINE_NATIVE_EXEC=auto".to_vec(),
            b"APPINE_NATIVE_MAX_PROCS=64".to_vec(),
        ];
        assert!(
            reserve_for_exec(
                Tier::Native,
                Some(&helper),
                &auto_unrestricted_env,
                b"/bin/busybox",
                None
            )
            .is_none()
        );
        let pipewire_reserved = reserve_for_exec(
            Tier::Native,
            Some(&helper),
            &auto_unrestricted_env,
            b"/usr/bin/pipewire",
            None,
        );
        assert!(pipewire_reserved.is_some());
        drop(pipewire_reserved);
        let auto_unlimited_env = [
            b"APPINE_NATIVE_EXEC=auto".to_vec(),
            b"APPINE_NATIVE_MAX_PROCS=0".to_vec(),
        ];
        let dockerd_reserved = reserve_for_exec(
            Tier::Native,
            Some(&helper),
            &auto_unlimited_env,
            b"/usr/bin/dockerd",
            None,
        );
        assert!(dockerd_reserved.is_some());
        drop(dockerd_reserved);
        let auto_reserved = reserve_for_exec(
            Tier::Native,
            Some(&helper),
            &auto_constrained_env,
            b"/usr/bin/python3",
            None,
        );
        assert!(auto_reserved.is_some());
        drop(auto_reserved);
    }

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn join(&self, name: &str) -> std::path::PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Creates a synthetic `NativeProc` backed by a fresh SHM and control socketpair.
    /// Callers must hold `ACTIVE_PROCS_TEST_LOCK` so `ProcReservation` does not race with
    /// `proc_reservation_enforces_max_procs_and_releases_on_drop`.
    fn make_test_proc(host_pid: i32) -> (Arc<NativeProc>, OwnedFd) {
        let shm = ShmMapping::create().unwrap();
        let (hctrl, gctrl) = create_ctrl_socketpair().unwrap();
        let res = ProcReservation::try_acquire(Some(0)).unwrap();
        let proc = NativeProc::new_with_reservation(host_pid, false, None, shm, hctrl, true, res);
        (proc, gctrl)
    }

    fn assert_exec_seals(fd: RawFd) {
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        let expected =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        assert_eq!(seals & expected, expected);
    }

    fn pread_exact(fd: RawFd, len: usize) -> Vec<u8> {
        let mut buf = vec![0xffu8; len];
        assert_eq!(
            unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), len, 0) },
            len as isize
        );
        buf
    }

    #[test]
    fn exec_memfd_cache_seals_invalidates_handles_4k_and_16k_and_evicts_lru() {
        use std::io::{Seek, SeekFrom, Write};

        let mut cache = ExecMemfdCache::new(2, 64 * 1024);
        let dir = TempDir::new("appine-exec-cache-test");

        let p1 = dir.join("lib1.so");
        let mut f1 = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&p1)
            .unwrap();
        let payload1 = vec![0x11u8; 4096];
        f1.write_all(&payload1).unwrap();
        f1.sync_data().unwrap();

        // 1. Miss populates sealed memfd at 4 KiB page size.
        let m1 = cache
            .get_or_create_with_page_size(f1.as_raw_fd(), 0, 4096, 4096)
            .unwrap();
        assert_eq!(cache.stats(), (0, 1, 1, 4096));
        assert_exec_seals(m1.as_raw_fd());
        assert_eq!(pread_exact(m1.as_raw_fd(), 4096), payload1);

        // 2. Hit returns exact same Arc<OwnedFd>.
        let m1_hit = cache
            .get_or_create_with_page_size(f1.as_raw_fd(), 0, 4096, 4096)
            .unwrap();
        assert!(Arc::ptr_eq(&m1, &m1_hit));
        assert_eq!(cache.stats(), (1, 1, 1, 4096));

        // 3. File modification (size/mtime change) invalidates via key mismatch.
        f1.seek(SeekFrom::Start(0)).unwrap();
        let payload1_v2 = vec![0x22u8; 5000];
        f1.write_all(&payload1_v2).unwrap();
        f1.sync_data().unwrap();
        let m1_v2 = cache
            .get_or_create_with_page_size(f1.as_raw_fd(), 0, 4096, 4096)
            .unwrap();
        assert!(!Arc::ptr_eq(&m1, &m1_v2));
        assert_eq!(pread_exact(m1_v2.as_raw_fd(), 4096), &payload1_v2[..4096]);

        // 4. Unaligned mapping of a 4096-byte file still populates the full page (Linux mmap
        //    semantics) so a subsequent 4096-byte hit never executes zeroed tail bytes.
        let p_short = dir.join("short.so");
        let payload_short = vec![0x77u8; 4096];
        std::fs::write(&p_short, &payload_short).unwrap();
        let f_short = std::fs::File::open(&p_short).unwrap();
        let m_unaligned = cache
            .get_or_create_with_page_size(f_short.as_raw_fd(), 0, 100, 4096)
            .unwrap();
        let m_full = cache
            .get_or_create_with_page_size(f_short.as_raw_fd(), 0, 4096, 4096)
            .unwrap();
        assert!(Arc::ptr_eq(&m_unaligned, &m_full));
        assert_eq!(pread_exact(m_full.as_raw_fd(), 4096), payload_short);

        // 5. Past-EOF extra pages are rejected so direct mapping preserves Linux SIGBUS.
        assert_eq!(
            cache
                .get_or_create_with_page_size(f_short.as_raw_fd(), 0, 8192, 4096)
                .unwrap_err(),
            Errno::EINVAL
        );

        // 6. 16 KiB dynamic page size: rounds memfd size to 16 KiB, handles non-zero 16 KiB
        //    segment offset, and rejects 4 KiB-only unaligned offset.
        let p16 = dir.join("lib16k.so");
        let mut payload16 = vec![0x44u8; 16384];
        payload16.extend_from_slice(&vec![0x55u8; 10000]);
        std::fs::write(&p16, &payload16).unwrap();
        let f16 = std::fs::File::open(&p16).unwrap();
        assert_eq!(
            cache
                .get_or_create_with_page_size(f16.as_raw_fd(), 4096, 4096, 16384)
                .unwrap_err(),
            Errno::EINVAL
        );
        let m16 = cache
            .get_or_create_with_page_size(f16.as_raw_fd(), 16384, 10000, 16384)
            .unwrap();
        let mut st16: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(m16.as_raw_fd(), &mut st16) }, 0);
        assert_eq!(st16.st_size, 16384);
        let got16 = pread_exact(m16.as_raw_fd(), 16384);
        assert!(got16[..10000].iter().all(|&b| b == 0x55));
        assert!(got16[10000..].iter().all(|&b| b == 0x00));

        // 7. LRU eviction enforces both max_entries and max_bytes.
        let p2 = dir.join("lib2.so");
        std::fs::write(&p2, vec![0x33u8; 4096]).unwrap();
        let f2 = std::fs::File::open(&p2).unwrap();
        let _m2 = cache
            .get_or_create_with_page_size(f2.as_raw_fd(), 0, 4096, 4096)
            .unwrap();
        assert!(cache.stats().2 <= 2);
        assert!(cache.stats().3 <= 64 * 1024);
    }

    #[test]
    fn exec_memfd_cache_concurrent_get_or_create_returns_valid_sealed_fd() {
        let dir = TempDir::new("appine-exec-cache-conc");
        let path = dir.join("shared.so");
        let page = host_page_size() as usize;
        let payload = vec![0xABu8; page];
        std::fs::write(&path, &payload).unwrap();
        let file = Arc::new(std::fs::File::open(&path).unwrap());

        let cache = Arc::new(Mutex::new(ExecMemfdCache::new(
            EXEC_CACHE_MAX_ENTRIES,
            EXEC_CACHE_MAX_BYTES,
        )));
        let epoch_atom = Arc::new(AtomicU64::new(0));
        let epoch = epoch_atom.load(Ordering::Acquire);
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let f = Arc::clone(&file);
                let c = Arc::clone(&cache);
                let e = Arc::clone(&epoch_atom);
                std::thread::spawn(move || {
                    exec_memfd_get_or_create_in(&c, &e, f.as_raw_fd(), 0, page as u64, epoch)
                        .unwrap()
                })
            })
            .collect();

        let fds: Vec<Arc<OwnedFd>> = handles.into_iter().map(|h| h.join().unwrap().fd).collect();
        for fd in &fds {
            assert_exec_seals(fd.as_raw_fd());
            assert_eq!(pread_exact(fd.as_raw_fd(), page), payload);
        }
        // All threads must converge on the cached entry after insert_locked deduplication.
        let cached =
            exec_memfd_try_get_in(&cache, file.as_raw_fd(), 0, page as u64).expect("cached hit");
        assert!(fds.iter().any(|fd| Arc::ptr_eq(fd, &cached.fd)));

        // Advancing the epoch (simulating a concurrent Store::mark_dirty_object) must abort
        // exec_memfd_get_or_create_in with EAGAIN so torn bytes are never cached.
        let stale_epoch = epoch_atom.load(Ordering::Acquire);
        epoch_atom.fetch_add(1, Ordering::AcqRel);
        assert_eq!(
            exec_memfd_get_or_create_in(
                &cache,
                &epoch_atom,
                file.as_raw_fd(),
                0,
                page as u64,
                stale_epoch
            )
            .unwrap_err(),
            Errno::EAGAIN
        );
    }

    /// Builds a minimal valid ELF64 LE AArch64 image containing a single `SHT_PROGBITS |
    /// SHF_EXECINSTR` section filled with `insns` starting at file offset 0x100.
    fn build_minimal_aarch64_elf(insns: &[u32]) -> Vec<u8> {
        let code_off = 0x100usize;
        let code_size = insns.len() * 4;
        let sh_off = (code_off + code_size + 7) & !7;
        let total = sh_off + 2 * 64;
        let mut img = vec![0u8; total];

        // ELF64 LE AArch64 header
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // ELFCLASS64
        img[5] = 1; // ELFDATA2LSB
        img[6] = 1; // EV_CURRENT
        img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        img[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes()); // e_shoff
        img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        img[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        img[60..62].copy_from_slice(&2u16.to_le_bytes()); // e_shnum (NULL + .text)

        for (i, &w) in insns.iter().enumerate() {
            let p = code_off + i * 4;
            img[p..p + 4].copy_from_slice(&w.to_le_bytes());
        }

        // Section 1: SHT_PROGBITS (1), SHF_ALLOC | SHF_EXECINSTR (6)
        let s1 = sh_off + 64;
        img[s1 + 4..s1 + 8].copy_from_slice(&1u32.to_le_bytes());
        img[s1 + 8..s1 + 16].copy_from_slice(&6u64.to_le_bytes());
        img[s1 + 24..s1 + 32].copy_from_slice(&(code_off as u64).to_le_bytes());
        img[s1 + 32..s1 + 40].copy_from_slice(&(code_size as u64).to_le_bytes());
        img
    }

    #[test]
    fn svc_scan_cache_detects_patchable_svc_respects_skips_and_epoch() {
        const INSN_NOP: u32 = 0xd503_201f;
        const INSN_RET: u32 = 0xd65f_03c0;
        const MOV_X8_GETPID: u32 = 0xd280_0008 | (172 << 5);
        const MOV_X8_EXIT_GROUP: u32 = 0xd280_0008 | (94 << 5);
        const MOV_W8_MUNMAP: u32 = 0x5280_0008 | (215 << 5);

        let dir = TempDir::new("appine-svc-scan-cache");
        let cache = Mutex::new(SvcScanCache::new(2));
        let epoch = AtomicU64::new(1);

        // 1. Dynamically linked main with zero svc #0 -> cached as false (no-svc).
        let p_clean = dir.join("clean");
        let img_clean = build_minimal_aarch64_elf(&[INSN_NOP, INSN_RET]);
        std::fs::write(&p_clean, &img_clean).unwrap();
        let f_clean = std::fs::File::open(&p_clean).unwrap();
        assert!(!exec_seg_has_patchable_svc_in(
            &cache,
            &epoch,
            f_clean.as_raw_fd(),
            0,
            0,
            img_clean.len() as u64
        ));
        assert_eq!(lock_unpoison(&cache).stats(), (0, 1, 1));
        // Second call hits cache without re-scanning.
        assert!(!exec_seg_has_patchable_svc_in(
            &cache,
            &epoch,
            f_clean.as_raw_fd(),
            0,
            0,
            img_clean.len() as u64
        ));
        assert_eq!(lock_unpoison(&cache).stats(), (1, 1, 1));

        // 2. Binary with ONLY skipped svc #0 (exit_group / munmap) -> false.
        let p_skip = dir.join("skip_only");
        let img_skip = build_minimal_aarch64_elf(&[
            MOV_X8_EXIT_GROUP,
            INSN_SVC0,
            MOV_W8_MUNMAP,
            INSN_SVC0,
            INSN_RET,
        ]);
        std::fs::write(&p_skip, &img_skip).unwrap();
        let f_skip = std::fs::File::open(&p_skip).unwrap();
        assert!(!exec_seg_has_patchable_svc_in(
            &cache,
            &epoch,
            f_skip.as_raw_fd(),
            0,
            0,
            img_skip.len() as u64
        ));

        // 3. Binary with a patchable svc #0 (getpid) -> true, and evicts LRU under cap=2.
        let p_svc = dir.join("has_svc");
        let img_svc = build_minimal_aarch64_elf(&[INSN_NOP, MOV_X8_GETPID, INSN_SVC0, INSN_RET]);
        std::fs::write(&p_svc, &img_svc).unwrap();
        let f_svc = std::fs::File::open(&p_svc).unwrap();
        assert!(exec_seg_has_patchable_svc_in(
            &cache,
            &epoch,
            f_svc.as_raw_fd(),
            0,
            0,
            img_svc.len() as u64
        ));
        assert_eq!(lock_unpoison(&cache).stats().2, 2);

        // 4. Epoch bump invalidates prior cached entries so an overwritten binary re-scans.
        epoch.fetch_add(1, Ordering::AcqRel);
        std::fs::write(&p_clean, &img_svc).unwrap();
        let f_clean2 = std::fs::File::open(&p_clean).unwrap();
        assert!(exec_seg_has_patchable_svc_in(
            &cache,
            &epoch,
            f_clean2.as_raw_fd(),
            0,
            0,
            img_svc.len() as u64
        ));
    }

    #[test]
    fn exec_memfd_cache_patched_builds_pic_island_handles_zero_svc_16k_tail_slack_and_epoch() {
        const INSN_NOP: u32 = 0xd503_201f;
        const INSN_RET: u32 = 0xd65f_03c0;
        const MOV_X8_GETPID: u32 = 0xd280_0008 | (172 << 5);
        const MOV_X8_CLOCK: u32 = 0xd280_0008 | (113 << 5);
        const MOV_X8_EXIT_GROUP: u32 = 0xd280_0008 | (94 << 5);
        const MOV_W8_MUNMAP: u32 = 0x5280_0008 | (215 << 5);

        fn decode_branch_diff(insn: u32) -> (bool, i64) {
            let is_bl = (insn & 0xfc00_0000) == 0x9400_0000;
            assert!(
                is_bl || (insn & 0xfc00_0000) == 0x1400_0000,
                "expected b/bl, got {insn:#010x}"
            );
            let imm26 = (insn & 0x03ff_ffff) as i32;
            let sext = ((imm26 << 6) >> 6) as i64;
            (is_bl, sext << 2)
        }

        let dir = TempDir::new("appine-patched-exec-cache");
        let mut cache = ExecMemfdCache::new(4, 256 * 1024);

        // 1. ELF with 2 patchable svc #0 sites and 2 skipped sites (exit_group, munmap).
        let insns = [
            INSN_NOP,
            MOV_X8_GETPID,
            INSN_SVC0, // site 0 (at 0x100 + 8 = 0x108)
            MOV_X8_EXIT_GROUP,
            INSN_SVC0, // skipped
            MOV_W8_MUNMAP,
            INSN_SVC0, // skipped
            MOV_X8_CLOCK,
            INSN_SVC0, // site 1 (at 0x100 + 32 = 0x120)
            INSN_RET,
        ];
        let img = build_minimal_aarch64_elf(&insns);
        let p_patched = dir.join("libc.so.6");
        std::fs::write(&p_patched, &img).unwrap();
        let f_patched = std::fs::File::open(&p_patched).unwrap();

        // Include a 4 KiB past-EOF tail slack (mirroring ld-linux/ld-musl full-span mmap).
        let seg_len = 8192u64;
        let item = cache
            .get_or_create_patched_with_page_size(
                f_patched.as_raw_fd(),
                0,
                seg_len,
                0,
                img.len() as u64,
                4096,
            )
            .unwrap();
        assert_eq!(item.island_len, 4096);
        assert_exec_seals(item.fd.as_raw_fd());
        assert_eq!(cache.stats(), (0, 1, 1, seg_len + 4096));

        // Cache hit returns identical Arc<OwnedFd>.
        let item_hit = cache
            .get_or_create_patched_with_page_size(
                f_patched.as_raw_fd(),
                0,
                seg_len,
                0,
                img.len() as u64,
                4096,
            )
            .unwrap();
        assert!(Arc::ptr_eq(&item.fd, &item_hit.fd));
        assert_eq!(item_hit.island_len, 4096);
        assert_eq!(cache.stats().0, 1);

        // Verify sealed memfd contents: patched branches, preserved skipped svc #0s, header,
        // dispatch instructions, stubs, and rel_ret_table round-trip.
        let raw = pread_exact(item.fd.as_raw_fd(), (seg_len + item.island_len) as usize);
        let expected_sites = [0x108u32, 0x120u32];
        let skipped_sites = [0x110u32, 0x118u32];
        for &skip_off in &skipped_sites {
            let w = u32::from_le_bytes(
                raw[skip_off as usize..skip_off as usize + 4]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(
                w, INSN_SVC0,
                "skipped svc #0 at {skip_off:#x} must stay intact"
            );
        }

        let isl = &raw[seg_len as usize..];
        let hdr: FastSvcPicIslandHdr =
            unsafe { std::ptr::read_unaligned(isl.as_ptr().cast::<FastSvcPicIslandHdr>()) };
        assert_eq!(hdr.magic, FAST_SVC_PIC_ISLAND_MAGIC);
        assert_eq!(hdr.count, 2);
        assert_eq!(hdr.table_off, FAST_SVC_PIC_STUBS_OFF + 2 * 32);
        assert_eq!(hdr.island_delta, FAST_SVC_PIC_ISLAND_DELTA);
        assert_eq!(hdr.seg_len, seg_len);
        assert_eq!(hdr.island_len, 4096);

        for (idx, &expected_insn) in FAST_SVC_PIC_DISPATCH_INSNS.iter().enumerate() {
            let p = FAST_SVC_PIC_DISPATCH_OFF as usize + idx * 4;
            let got = u32::from_le_bytes(isl[p..p + 4].try_into().unwrap());
            assert_eq!(got, expected_insn);
        }

        for (i, &site_off) in expected_sites.iter().enumerate() {
            let stub_off = (FAST_SVC_PIC_STUBS_OFF + (i as u64) * 32) as i64;
            let site_insn = u32::from_le_bytes(
                raw[site_off as usize..site_off as usize + 4]
                    .try_into()
                    .unwrap(),
            );
            let (is_bl, diff) = decode_branch_diff(site_insn);
            assert!(!is_bl);
            assert_eq!(
                i64::from(site_off) + diff,
                FAST_SVC_PIC_ISLAND_DELTA + stub_off
            );

            let bl_off = stub_off as usize + 12;
            let (is_bl, bl_diff) = decode_branch_diff(u32::from_le_bytes(
                isl[bl_off..bl_off + 4].try_into().unwrap(),
            ));
            assert!(is_bl);
            assert_eq!(stub_off + 12 + bl_diff, FAST_SVC_PIC_DISPATCH_OFF as i64);

            let ret_b_off = stub_off as usize + 28;
            let (is_bl, ret_diff) = decode_branch_diff(u32::from_le_bytes(
                isl[ret_b_off..ret_b_off + 4].try_into().unwrap(),
            ));
            assert!(!is_bl);
            assert_eq!(
                FAST_SVC_PIC_ISLAND_DELTA + stub_off + 28 + ret_diff,
                i64::from(site_off) + 4
            );

            let tbl_pos = (hdr.table_off + (i as u64) * 8) as usize;
            let rel_ret = i64::from_le_bytes(isl[tbl_pos..tbl_pos + 8].try_into().unwrap());
            assert_eq!(rel_ret + hdr.island_delta - 4, i64::from(site_off));
        }

        // 2. ELF with 0 patchable svc #0 sites returns island_len == 0 (unpatched memfd).
        let img_clean = build_minimal_aarch64_elf(&[MOV_X8_EXIT_GROUP, INSN_SVC0, INSN_RET]);
        let p_clean = dir.join("clean.so");
        std::fs::write(&p_clean, &img_clean).unwrap();
        let f_clean = std::fs::File::open(&p_clean).unwrap();
        let clean_item = cache
            .get_or_create_patched_with_page_size(
                f_clean.as_raw_fd(),
                0,
                4096,
                0,
                img_clean.len() as u64,
                4096,
            )
            .unwrap();
        assert_eq!(clean_item.island_len, 0);
        assert_exec_seals(clean_item.fd.as_raw_fd());
        let mut st_clean: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::fstat(clean_item.fd.as_raw_fd(), &mut st_clean) },
            0
        );
        assert_eq!(st_clean.st_size, 4096);

        // 3. 16 KiB page size rounds both seg_len and island_len to 16 KiB, and rejects
        //    excessive tail slack beyond FAST_SVC_PIC_MAX_TAIL_SLACK_BYTES.
        let item16 = cache
            .get_or_create_patched_with_page_size(
                f_patched.as_raw_fd(),
                0,
                16384,
                0,
                img.len() as u64,
                16384,
            )
            .unwrap();
        assert_eq!(item16.island_len, 16384);
        let mut st16: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(item16.fd.as_raw_fd(), &mut st16) }, 0);
        assert_eq!(st16.st_size, 32768);
        assert_eq!(
            cache
                .get_or_create_patched_with_page_size(
                    f_patched.as_raw_fd(),
                    0,
                    FAST_SVC_PIC_MAX_TAIL_SLACK_BYTES + 32768,
                    0,
                    img.len() as u64,
                    16384,
                )
                .unwrap_err(),
            Errno::EINVAL
        );

        // 4. Epoch bump aborts exec_memfd_get_or_create_patched_in with EAGAIN.
        let shared_cache = Mutex::new(ExecMemfdCache::new(4, 256 * 1024));
        let epoch = AtomicU64::new(7);
        assert_eq!(
            exec_memfd_get_or_create_patched_in(
                &shared_cache,
                &epoch,
                f_patched.as_raw_fd(),
                0,
                host_page_size(),
                0,
                img.len() as u64,
                6,
            )
            .unwrap_err(),
            Errno::EAGAIN
        );
    }

    #[test]
    fn lazy_fp_slot_roundtrip_and_deliver_sig_frame_encoding() {
        let shm = ShmMapping::create().expect("create shm");
        let slot = shm.slot(0);
        let mmu = appine_engine::Mmu::new();
        let mut cpu = unsafe { Cpu::new(&mmu) };
        let mut src_cpu = unsafe { Cpu::new(&mmu) };

        // 1. REGS_VALID_GPRS loads GPRs/SP/PC/PSTATE without overwriting CpuState FP/TPIDR.
        let st = cpu.state_mut();
        st.tpidr_el0 = 0xaaaa_bbbb_cccc_dddd;
        st.fpcr = 1 << 22;
        st.fpsr = 1 << 4;
        st.v[0] = [0x1111, 0x2222];

        let src = src_cpu.state_mut();
        src.x[0] = 42;
        src.x[8] = 63;
        src.sp = 0x3f_ef00_0000;
        src.pc = 0x40_0000;
        slot.store_gprs(src);

        assert_eq!(slot.load_into_cpu(st), LazyRegs::FpOnly);
        assert_eq!(st.x[0], 42);
        assert_eq!(st.x[8], 63);
        assert_eq!(st.sp, 0x3f_ef00_0000);
        assert_eq!(st.pc, 0x40_0000);
        assert_eq!(st.tpidr_el0, 0xaaaa_bbbb_cccc_dddd);
        assert_eq!(st.fpcr, 1 << 22);
        assert_eq!(st.v[0], [0x1111, 0x2222]);

        // 1b. REGS_VALID_NONE loads only args[0..5]/nr/sp/pc/pstate and preserves kernel-updated
        //     x[0]/x[8]/sp/pc when load_missing_regs_into_cpu materializes x[6..8]/x[9..31]+FP.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).args).write([10, 11, 12, 13, 14, 15]);
            std::ptr::addr_of_mut!((*slot.ptr).nr).write(56);
            std::ptr::addr_of_mut!((*slot.ptr).sp).write(0x3f_ee00_0000);
            std::ptr::addr_of_mut!((*slot.ptr).pc).write(0x41_0000);
            std::ptr::addr_of_mut!((*slot.ptr).regs_valid).write(REGS_VALID_NONE);
        }
        st.x[6] = 0xbad6;
        st.x[19] = 0xbad19;
        assert_eq!(slot.load_into_cpu(st), LazyRegs::GprsAndFp);
        assert_eq!(st.x[..6], [10, 11, 12, 13, 14, 15]);
        assert_eq!(st.x[8], 56);
        assert_eq!(st.x[6], 0xbad6);
        assert_eq!(st.x[19], 0xbad19);
        // Simulate syscall return + restart rewrite, then materialize missing regs from helper.
        st.x[0] = 999;
        st.x[8] = 128;
        st.pc = 0x40_fffc;
        src.x[0] = 10;
        src.x[6] = 0x6666;
        src.x[7] = 0x7777;
        src.x[8] = 56;
        src.x[19] = 0x1919_1919;
        src.x[30] = 0x3030_3030;
        src.tpidr_el0 = 0xfeed_face;
        src.v[7] = [0x77, 0x88];
        slot.store_cpu(src);
        slot.load_missing_regs_into_cpu(st, true);
        assert_eq!(
            st.x[0], 999,
            "must preserve kernel syscall return / orig_x0"
        );
        assert_eq!(st.x[8], 128, "must preserve NR_RESTART_SYSCALL");
        assert_eq!(st.pc, 0x40_fffc, "must preserve rewound PC");
        assert_eq!(st.x[6], 0x6666);
        assert_eq!(st.x[7], 0x7777);
        assert_eq!(st.x[19], 0x1919_1919);
        assert_eq!(st.x[30], 0x3030_3030);
        assert_eq!(st.tpidr_el0, 0xfeed_face);
        assert_eq!(st.v[7], [0x77, 0x88]);

        // 2. load_fp_into_cpu materializes TPIDR/FPCR/FPSR/v0..v31 after ACT_FETCH_FP.
        src.tpidr_el0 = 0x1234_5678;
        src.fpcr = 1 << 24;
        src.fpsr = 0x1f;
        src.v[31] = [0xdead, 0xbeef];
        slot.store_cpu(src);
        assert_eq!(slot.load_into_cpu(st), LazyRegs::None);
        assert_eq!(st.tpidr_el0, 0x1234_5678);
        assert_eq!(st.fpcr, 1 << 24);
        assert_eq!(st.fpsr, 0x1f);
        assert_eq!(st.v[31], [0xdead, 0xbeef]);

        // 3. reply_cpu_state encodes <= 4 lazy-FP sigframes in aux0..aux3 and > 4 in slot->v.
        let old_pc = src.pc;
        let old_sp = src.sp;
        let old_pstate = crate::ptrace::pstate_of(src);
        src.pc = 0x50_0000;
        reply_cpu_state(
            slot,
            None,
            src,
            old_pc,
            old_sp,
            old_pstate,
            false,
            false,
            LazyRegs::FpOnly,
            &[0x1000_0000, 0x2000_0000],
            None,
            0,
        );
        unsafe {
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).action).read(),
                ACT_DELIVER_SIG
            );
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).aux_u32).read(),
                DELIVER_SIG_KEEP_LIVE_FP | (2 << 8)
            );
            assert_eq!(std::ptr::addr_of!((*slot.ptr).aux0).read(), 0x1000_0000);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).aux1).read(), 0x2000_0000);
        }

        let six_frames = [
            0x1000_0000u64,
            0x2000_0000,
            0x3000_0000,
            0x4000_0000,
            0x5000_0000,
            0x6000_0000,
        ];
        reply_cpu_state(
            slot,
            None,
            src,
            old_pc,
            old_sp,
            old_pstate,
            false,
            false,
            LazyRegs::FpOnly,
            &six_frames,
            None,
            0,
        );
        unsafe {
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).aux_u32).read(),
                DELIVER_SIG_KEEP_LIVE_FP | (6 << 8)
            );
            let v = std::ptr::addr_of!((*slot.ptr).v).read();
            assert_eq!(&v[..6], &six_frames);
        }
    }

    #[test]
    fn map_fd_ack_policy_and_deferred_piggyback_drain() {
        // Pinned GPU/ALSA mappings, MAP_FIXED overlapping pinned, and writable overlay holds
        // ALWAYS use SyncRpc.
        assert_eq!(
            map_fd_ack_mode(true, false, false, true),
            MapAckMode::SyncRpc
        );
        assert_eq!(
            map_fd_ack_mode(true, false, false, false),
            MapAckMode::SyncRpc
        );
        assert_eq!(
            map_fd_ack_mode(false, true, false, true),
            MapAckMode::SyncRpc
        );
        assert_eq!(
            map_fd_ack_mode(false, true, false, false),
            MapAckMode::SyncRpc
        );
        assert_eq!(
            map_fd_ack_mode(false, false, true, true),
            MapAckMode::SyncRpc
        );
        assert_eq!(
            map_fd_ack_mode(false, false, true, false),
            MapAckMode::SyncRpc
        );
        // Non-pinned labeled mappings without holds use 0-extra-RPC DeferredPiggyback; unlabeled
        // uses None.
        assert_eq!(
            map_fd_ack_mode(false, false, false, true),
            MapAckMode::DeferredPiggyback
        );
        assert_eq!(
            map_fd_ack_mode(false, false, false, false),
            MapAckMode::None
        );

        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let (proc, _gctrl) = make_test_proc(0);

        let mut mm = crate::mm::Mm::new();
        mm.set_native(12345);

        // 1. Pending record does not mutate Mm until helper writes last_map_seq.
        let seq1 = proc.alloc_map_seq();
        proc.push_deferred_map(DeferredMapRecord {
            slot_idx: 0,
            seq: seq1,
            offset: 0x10000,
            name: Some(b"/usr/lib/libdemo.so".to_vec()),
            ino: 42,
            shared_file_id: None,
            map_flags: 0,
            mnt: None,
        });
        proc.drain_deferred_maps(&mut mm);
        assert!(mm.native_label_for(0x2000_0000, 0x2000_4000).is_none());

        // 2. Helper publishes successful VA and seq -> drain records label with original guest off.
        let slot0 = proc.shm.slot(0);
        unsafe {
            std::ptr::addr_of_mut!((*slot0.ptr).last_map_va).write(0x2000_0000);
            std::ptr::addr_of_mut!((*slot0.ptr).last_map_len).write(0x4000);
        }
        slot0.last_map_seq().store(seq1, Ordering::Release);
        proc.drain_deferred_maps(&mut mm);
        let (s, entry) = mm
            .native_label_for(0x2000_0000, 0x2000_4000)
            .expect("deferred label recorded");
        assert_eq!(s, 0x2000_0000);
        assert_eq!(entry.end, 0x2000_4000);
        assert_eq!(entry.offset, 0x10000);
        assert_eq!(entry.ino, 42);
        assert!(!proc.has_deferred_maps.load(Ordering::Acquire));

        // 3. Helper publishes negative errno -> drain discards record without polluting Mm.
        let seq2 = proc.alloc_map_seq();
        proc.push_deferred_map(DeferredMapRecord {
            slot_idx: 0,
            seq: seq2,
            offset: 0,
            name: Some(b"/usr/lib/libfail.so".to_vec()),
            ino: 99,
            shared_file_id: None,
            map_flags: 0,
            mnt: None,
        });
        unsafe {
            std::ptr::addr_of_mut!((*slot0.ptr).last_map_va).write((-libc::ENOMEM as i64) as u64);
            std::ptr::addr_of_mut!((*slot0.ptr).last_map_len).write(0);
            std::ptr::addr_of_mut!((*slot0.ptr).last_map_commit_seq).write(2);
        }
        slot0.last_map_seq().store(seq2, Ordering::Release);
        proc.drain_deferred_maps(&mut mm);
        assert!(!proc.has_deferred_maps.load(Ordering::Acquire));
        assert!(mm.native_label_for(0x3000_0000, 0x3000_4000).is_none());

        // 4. Out-of-order multi-slot completion applies strictly in ascending commit_seq order
        //    so an older mapping never overwrites a newer one at the same VA.
        let s1 = proc.alloc_slot().expect("slot 1");
        let seq_old = proc.alloc_map_seq();
        let seq_new = proc.alloc_map_seq();
        // Push newer record first, older record second: commit_seq must order older before newer.
        proc.push_deferred_map(DeferredMapRecord {
            slot_idx: s1,
            seq: seq_new,
            offset: 0x20000,
            name: Some(b"/usr/lib/libnew.so".to_vec()),
            ino: 200,
            shared_file_id: None,
            map_flags: 0,
            mnt: None,
        });
        proc.push_deferred_map(DeferredMapRecord {
            slot_idx: 0,
            seq: seq_old,
            offset: 0x10000,
            name: Some(b"/usr/lib/libold.so".to_vec()),
            ino: 100,
            shared_file_id: None,
            map_flags: 0,
            mnt: None,
        });
        let slot1 = proc.shm.slot(s1);
        unsafe {
            std::ptr::addr_of_mut!((*slot0.ptr).last_map_va).write(0x2500_0000);
            std::ptr::addr_of_mut!((*slot0.ptr).last_map_len).write(0x4000);
            std::ptr::addr_of_mut!((*slot0.ptr).last_map_commit_seq).write(10);
            std::ptr::addr_of_mut!((*slot1.ptr).last_map_va).write(0x2500_0000);
            std::ptr::addr_of_mut!((*slot1.ptr).last_map_len).write(0x4000);
            std::ptr::addr_of_mut!((*slot1.ptr).last_map_commit_seq).write(11);
        }
        slot0.last_map_seq().store(seq_old, Ordering::Release);
        slot1.last_map_seq().store(seq_new, Ordering::Release);
        proc.drain_deferred_maps(&mut mm);
        let (_, winner) = mm
            .native_label_for(0x2500_0000, 0x2500_4000)
            .expect("winner label recorded");
        assert_eq!(winner.ino, 200);
        assert_eq!(
            winner.name.as_deref(),
            Some(b"/usr/lib/libnew.so".as_slice())
        );
        proc.free_slot(s1, true);
    }

    #[test]
    fn ctrl_op_wait_ctrl_drained_serializes_concurrent_sends_and_exits_on_helper_death() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        // Use own PID so helper_exited() reports alive until we mark reaped.
        let (proc, _gctrl) = make_test_proc(std::process::id() as i32);

        // Uncontended fast path returns immediately when ctrl_rx_seq == tx_seq.
        assert!(wait_ctrl_drained(&proc, 0));

        // Simulate in-flight non-pinned ACT_MAP_FD (tx_seq=1, ctrl_rx_seq=0): waiter blocks until
        // helper thread increments ctrl_rx_seq and wakes ctrl_rx_wait.
        let proc_bg = Arc::clone(&proc);
        let waker = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(10));
            let hdr = proc_bg.shm.hdr();
            hdr.ctrl_rx_seq.fetch_add(1, Ordering::SeqCst);
            if hdr.ctrl_rx_wait.load(Ordering::SeqCst) != 0 {
                futex_wake(&hdr.ctrl_rx_seq, 1);
            }
        });
        assert!(wait_ctrl_drained(&proc, 1));
        waker.join().unwrap();

        // If the helper exits before draining, wait_ctrl_drained returns false without hanging.
        proc.reaped.store(true, Ordering::Release);
        assert!(!wait_ctrl_drained(&proc, 2));
    }

    #[test]
    fn zygote_exec_args_support_direct_and_android_linker64_and_env_toggle() {
        assert!(zygote_enabled_with_host(&[], None));
        assert!(!zygote_enabled_with_host(
            &[b"APPINE_NATIVE_ZYGOTE=0".to_vec()],
            Some(b"1")
        ));
        assert!(zygote_enabled_with_host(
            &[b"APPINE_NATIVE_ZYGOTE=1".to_vec()],
            Some(b"0")
        ));
        assert!(!zygote_enabled_with_host(&[], Some(b"off")));

        let direct = HelperLaunch::Direct {
            exe: CString::new("/usr/libexec/appine/libappine_native_guest.so").unwrap(),
        };
        let (prog_d, argv_d) = build_helper_exec_args(&direct, true);
        assert_eq!(
            unsafe { CStr::from_ptr(prog_d) },
            c"/usr/libexec/appine/libappine_native_guest.so"
        );
        assert_eq!(
            unsafe { CStr::from_ptr(argv_d[0]) },
            c"/usr/libexec/appine/libappine_native_guest.so"
        );
        assert_eq!(unsafe { CStr::from_ptr(argv_d[1]) }, c"--zygote");
        assert!(argv_d[2].is_null());

        let apk_target = "/data/app/~~abc==/io.github.mthli.appine-xyz==/base.apk!/lib/arm64-v8a/libappine_native_guest.so";
        let linker = HelperLaunch::AndroidLinker {
            linker: CString::new("/system/bin/linker64").unwrap(),
            target: CString::new(apk_target).unwrap(),
        };
        let (prog_l, argv_l) = build_helper_exec_args(&linker, true);
        assert_eq!(unsafe { CStr::from_ptr(prog_l) }, c"/system/bin/linker64");
        assert_eq!(
            unsafe { CStr::from_ptr(argv_l[0]) },
            c"/system/bin/linker64"
        );
        assert_eq!(
            unsafe { CStr::from_ptr(argv_l[1]) }.to_str().unwrap(),
            apk_target
        );
        assert_eq!(unsafe { CStr::from_ptr(argv_l[2]) }, c"--zygote");
        assert!(argv_l[3].is_null());
    }

    #[test]
    fn zygote_client_spawns_reaps_and_cleans_up_zero_leaks() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let (host_sock, z_sock) = create_ctrl_socketpair().unwrap();

        let zpid = unsafe { libc::fork() };
        assert!(zpid >= 0);
        if zpid == 0 {
            drop(host_sock);
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = libc::SIG_IGN;
                sa.sa_flags = libc::SA_NOCLDWAIT;
                libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
            }
            let fd = z_sock.as_raw_fd();
            loop {
                let mut req = ZygoteReq::default();
                let mut iov = libc::iovec {
                    iov_base: (&mut req as *mut ZygoteReq).cast(),
                    iov_len: std::mem::size_of::<ZygoteReq>(),
                };
                let mut cbuf = [0u8; 64];
                let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
                msg.msg_iov = &mut iov;
                msg.msg_iovlen = 1;
                msg.msg_control = cbuf.as_mut_ptr().cast();
                msg.msg_controllen = cbuf.len() as _;
                let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
                if n <= 0 {
                    unsafe { libc::_exit(0) };
                }
                let mut rfds = [-1i32; 2];
                unsafe {
                    let cm = libc::CMSG_FIRSTHDR(&msg);
                    if !cm.is_null()
                        && (*cm).cmsg_level == libc::SOL_SOCKET
                        && (*cm).cmsg_type == libc::SCM_RIGHTS
                    {
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(cm),
                            rfds.as_mut_ptr().cast::<u8>(),
                            std::mem::size_of_val(&rfds),
                        );
                    }
                }
                let cpid = unsafe { libc::fork() };
                if cpid == 0 {
                    unsafe {
                        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                        libc::close(fd);
                    }
                    let marker = [0x5Au8];
                    let _ = unsafe { libc::send(rfds[1], marker.as_ptr().cast(), 1, 0) };
                    loop {
                        unsafe { libc::pause() };
                    }
                }
                unsafe {
                    if rfds[0] >= 0 {
                        libc::close(rfds[0]);
                    }
                    if rfds[1] >= 0 {
                        libc::close(rfds[1]);
                    }
                }
                let resp = ZygoteResp {
                    child_pid: cpid,
                    err: 0,
                };
                let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, cpid, 0u32) } as RawFd;
                let resp_bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&resp as *const ZygoteResp).cast::<u8>(),
                        std::mem::size_of::<ZygoteResp>(),
                    )
                };
                if pidfd >= 0 {
                    let _ = send_ctrl_fds(fd, resp_bytes, &[pidfd]);
                    unsafe { libc::close(pidfd) };
                } else {
                    let _ = send_ctrl_fds(fd, resp_bytes, &[]);
                }
            }
        }
        drop(z_sock);

        let helper = HelperLaunch::Direct {
            exe: CString::new("/usr/libexec/appine/fake-zygote").unwrap(),
        };
        let client = ZygoteClient::from_parts(helper, zpid, host_sock);
        let mut child_pids = Vec::new();
        for _ in 0..8 {
            let shm = ShmMapping::create().unwrap();
            let (hctrl, gctrl) = create_ctrl_socketpair().unwrap();
            let (cpid, pidfd) = client
                .spawn(shm.fd.as_raw_fd(), gctrl.as_raw_fd(), false)
                .expect("zygote spawn");
            drop(gctrl);
            assert!(cpid > 0);
            assert!(pidfd.is_some(), "expected pidfd via SCM_RIGHTS");
            let mut b = [0u8; 1];
            recv_ctrl_exact(hctrl.as_raw_fd(), &mut b).unwrap();
            assert_eq!(b[0], 0x5A);

            let res = ProcReservation::try_acquire(Some(0)).unwrap();
            let proc = NativeProc::new_with_reservation(cpid, false, pidfd, shm, hctrl, true, res);
            assert!(!helper_exited(&proc));
            child_pids.push(cpid);
            drop(proc); // Kills child via pidfd_send_signal; Zygote's SA_NOCLDWAIT auto-reaps!
        }

        for &cpid in &child_pids {
            let mut dead = false;
            for _ in 0..100 {
                if unsafe { libc::kill(cpid, 0) } != 0 {
                    dead = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            assert!(dead, "child pid {cpid} leaked or stayed zombie");
        }

        drop(client);
        assert_ne!(unsafe { libc::kill(zpid, 0) }, 0, "zygote pid leaked");
    }

    #[test]
    fn zygote_fork_failure_preserves_healthy_zygote_and_live_children() {
        let (host_sock, z_sock) = create_ctrl_socketpair().unwrap();
        let zpid = unsafe { libc::fork() };
        assert!(zpid >= 0);
        if zpid == 0 {
            drop(host_sock);
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            }
            let fd = z_sock.as_raw_fd();
            // Reply to one spawn with a transient ForkFailed (-EAGAIN) and stay alive.
            let mut req = ZygoteReq::default();
            let req_bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    (&mut req as *mut ZygoteReq).cast::<u8>(),
                    std::mem::size_of::<ZygoteReq>(),
                )
            };
            if recv_ctrl_exact_with_optional_fd(fd, req_bytes).is_ok() {
                let resp = ZygoteResp {
                    child_pid: -1,
                    err: libc::EAGAIN,
                };
                let resp_bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&resp as *const ZygoteResp).cast::<u8>(),
                        std::mem::size_of::<ZygoteResp>(),
                    )
                };
                let _ = send_ctrl_fds(fd, resp_bytes, &[]);
            }
            loop {
                unsafe { libc::pause() };
            }
        }
        drop(z_sock);

        let helper = HelperLaunch::Direct {
            exe: CString::new("/usr/libexec/appine/fake-zygote-eagain").unwrap(),
        };
        let client = ZygoteClient::from_parts(helper, zpid, host_sock);
        let shm = ShmMapping::create().unwrap();
        let (_hctrl, gctrl) = create_ctrl_socketpair().unwrap();
        let err = client
            .spawn(shm.fd.as_raw_fd(), gctrl.as_raw_fd(), false)
            .unwrap_err();
        assert_eq!(err, ZygoteSpawnErr::ForkFailed(Errno::EAGAIN));
        // Healthy Zygote must remain alive until explicitly dropped.
        assert_eq!(unsafe { libc::kill(zpid, 0) }, 0);
        drop(client);
        assert_ne!(unsafe { libc::kill(zpid, 0) }, 0);
    }

    #[test]
    fn zygote_pdeathsig_survives_initiator_thread_exit_and_falls_back_on_crash() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        *lock_unpoison(&ZYGOTE_SPAWNER) = None;
        let dir = TempDir::new("appine_zygote_test");

        // 1. Verify PR_SET_PDEATHSIG survives exit of the transient thread that called start().
        let script = dir.join("fake_zygote.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\n[ \"$1\" = \"--zygote\" ] || exit 99\nexec sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let launch = HelperLaunch::Direct {
            exe: CString::new(script.to_str().unwrap()).unwrap(),
        };

        let launch_clone = launch.clone();
        let client = std::thread::spawn(move || {
            ZygoteClient::start(&launch_clone).expect("start persistent-spawner-backed zygote")
        })
        .join()
        .expect("initiator thread joined");

        let zpid = client.pid;
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert_eq!(
            unsafe { libc::kill(zpid, 0) },
            0,
            "zygote died when transient initiator thread exited"
        );
        drop(client);
        assert_ne!(
            unsafe { libc::kill(zpid, 0) },
            0,
            "zygote pid leaked on drop"
        );

        // 2. Verify spawn_helper_process falls back cleanly to direct fork+execve if --zygote
        //    crashes/exits with EOF immediately.
        let fallback_script = dir.join("fallback_helper.sh");
        std::fs::write(
            &fallback_script,
            "#!/bin/sh\nif [ \"$1\" = \"--zygote\" ]; then exit 1; fi\nexec sleep 5\n",
        )
        .unwrap();
        std::fs::set_permissions(&fallback_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fb_launch = HelperLaunch::Direct {
            exe: CString::new(fallback_script.to_str().unwrap()).unwrap(),
        };
        let channels = alloc_helper_channels().unwrap();
        let spawned =
            spawn_helper_process(&fb_launch, true, false, host_page_size(), channels, false)
                .expect("fallback direct spawn");
        assert!(
            spawned.direct_child,
            "expected direct fallback when --zygote exits"
        );
        assert!(spawned.pidfd.is_none());
        assert!(spawned.zygote_hello.is_none());
        assert!(!spawned.pipelined_sent);
        assert!(spawned.host_pid > 0);
        unsafe {
            libc::kill(spawned.host_pid, libc::SIGKILL);
            let mut st: libc::c_int = 0;
            libc::waitpid(spawned.host_pid, &mut st, 0);
        }
        drop(spawned.host_ctrl);
    }

    #[test]
    fn sync_maps_in_flight_blocks_wait_all_deferred_maps_done_until_committed() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        // Use our own PID as a live placeholder helper so `helper_exited` stays false.
        let (proc, _gctrl) = make_test_proc(std::process::id() as i32);
        proc.mark_clean_exit();

        let guard = SyncMapFlightGuard::new(&proc);
        let done = Arc::new(AtomicBool::new(false));
        let done_t = Arc::clone(&done);
        let proc_t = Arc::clone(&proc);
        let waiter = std::thread::spawn(move || {
            let ok = wait_all_deferred_maps_done(&proc_t);
            assert!(ok);
            done_t.store(true, Ordering::Release);
        });

        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(
            !done.load(Ordering::Acquire),
            "wait_all_deferred_maps_done returned while SyncRpc BKL commit was still in flight"
        );
        drop(guard);
        waiter.join().unwrap();
        assert!(done.load(Ordering::Acquire));

        // ForkFlightGuard must likewise hold off wait_fork_settled until fork_native finishes.
        let fguard = ForkFlightGuard::begin(Arc::clone(&proc));
        let fdone = Arc::new(AtomicBool::new(false));
        let fdone_t = Arc::clone(&fdone);
        let proc_f = Arc::clone(&proc);
        let fwaiter = std::thread::spawn(move || {
            assert!(wait_fork_settled(&proc_f));
            fdone_t.store(true, Ordering::Release);
        });
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(
            !fdone.load(Ordering::Acquire),
            "wait_fork_settled returned while fork snapshot was still in flight"
        );
        drop(fguard);
        fwaiter.join().unwrap();
        assert!(fdone.load(Ordering::Acquire));
    }

    #[test]
    fn fork_unmap_barrier_orders_pre_fork_and_post_fork_unmaps_exactly() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let (proc, _gctrl) = make_test_proc(std::process::id() as i32);
        proc.mark_clean_exit();

        assert_eq!(decode_unmap_seq_tag(0), None);
        assert_eq!(decode_unmap_seq_tag(UNMAP_SEQ_VALID_BIT | 42), Some(42));

        // 1. Out-of-order commits advance `unmap_done_seq` only contiguously.
        proc.mark_unmap_committed(2);
        assert_eq!(proc.unmap_done_seq.load(Ordering::Acquire), 0);
        proc.mark_unmap_committed(1);
        assert_eq!(proc.unmap_done_seq.load(Ordering::Acquire), 2);

        // 2. While FORK_BARRIER_PENDING is armed, any unmap waits until fork_unmap_seq is published;
        //    once published as 3, pre-fork seq=3 unblocks immediately while post-fork seq=4 waits
        //    until ForkFlightGuard drops after fork_native.
        let fguard = ForkFlightGuard::begin(Arc::clone(&proc));
        let pre_passed = Arc::new(AtomicBool::new(false));
        let post_passed = Arc::new(AtomicBool::new(false));

        let pre_done = Arc::clone(&pre_passed);
        let proc_pre = Arc::clone(&proc);
        let pre_t = std::thread::spawn(move || {
            wait_unmap_fork_barrier(&proc_pre, 3);
            pre_done.store(true, Ordering::Release);
            let _g = UnmapCommitGuard::new(&proc_pre, 3);
        });

        let post_done = Arc::clone(&post_passed);
        let proc_post = Arc::clone(&proc);
        let post_t = std::thread::spawn(move || {
            wait_unmap_fork_barrier(&proc_post, 4);
            post_done.store(true, Ordering::Release);
            let _g = UnmapCommitGuard::new(&proc_post, 4);
        });

        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(
            !pre_passed.load(Ordering::Acquire),
            "pre-fork unmap must wait while FORK_BARRIER_PENDING"
        );
        assert!(
            !post_passed.load(Ordering::Acquire),
            "post-fork unmap must wait while FORK_BARRIER_PENDING"
        );

        // Publish fork_unmap_seq = 3: pre-fork seq=3 must unblock and commit so
        // wait_pre_fork_unmaps_committed(3) completes while post-fork seq=4 stays blocked.
        fguard.publish_unmap_seq(3);
        assert!(wait_pre_fork_unmaps_committed(&proc, 3));
        pre_t.join().unwrap();
        assert!(pre_passed.load(Ordering::Acquire));
        assert_eq!(proc.unmap_done_seq.load(Ordering::Acquire), 3);

        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(
            !post_passed.load(Ordering::Acquire),
            "post-fork unmap must stay blocked until ForkFlightGuard drops"
        );

        drop(fguard);
        post_t.join().unwrap();
        assert!(post_passed.load(Ordering::Acquire));
        assert_eq!(proc.unmap_done_seq.load(Ordering::Acquire), 4);

        // 3. Verify modular 32-bit wraparound across u32::MAX -> 0 -> 1.
        assert!(seq_le(u32::MAX, 0));
        assert!(seq_le(u32::MAX, 1));
        assert!(!seq_le(0, u32::MAX));
        assert!(seq_ge(0, u32::MAX));
        assert!(seq_ge(1, u32::MAX));
        assert!(!seq_ge(u32::MAX, 0));
    }

    #[test]
    fn trim_memory_clears_exec_memfd_cache() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let dir = TempDir::new("appine-exec-cache-trim");
        let path = dir.join("trim.so");
        let page = host_page_size();
        std::fs::write(&path, vec![0x5Au8; page as usize]).unwrap();
        let file = std::fs::File::open(&path).unwrap();

        let (key, copy_len) = ExecMemfdCache::key_for(file.as_raw_fd(), 0, page).unwrap();
        let mfd = ExecMemfd {
            fd: Arc::new(
                build_sealed_exec_memfd(file.as_raw_fd(), 0, copy_len, key.seg_len).unwrap(),
            ),
            island_len: 0,
        };
        {
            let mut cache = lock_unpoison(global_exec_cache());
            cache.insert_locked(key, mfd, key.seg_len);
        }

        let machine = crate::Machine::start(&crate::MachineOptions {
            tier: crate::Tier::Interpreter,
            native_guest: None,
            rootfs: None,
            dbt_cache_dir: None,
            memory_limit: Some(u64::MAX),
            low_port_offset: None,
            always_map_low_ports: false,
            exception_trace: false,
        })
        .unwrap();

        let shm_for_trim = ShmMapping::create().expect("create shm for trim");
        recycle_shm(shm_for_trim, None, 0);
        assert!(
            !lock_unpoison(&SHM_POOL).is_empty(),
            "SHM_POOL must hold recycled mapping before trim_memory"
        );

        let before_epoch = exec_cache_epoch();
        machine.trim_memory();
        assert!(
            exec_cache_epoch() > before_epoch,
            "Machine::trim_memory must advance EXEC_CACHE_EPOCH"
        );
        assert!(
            exec_memfd_try_get(file.as_raw_fd(), 0, page).is_none(),
            "Machine::trim_memory must clear cached exec memfds"
        );
        assert!(
            lock_unpoison(&SHM_POOL).is_empty(),
            "Machine::trim_memory must drain SHM_POOL"
        );
    }

    #[test]
    fn zygote_wedged_live_times_out_without_killing_and_reaps_once_on_exit() {
        let (host_sock, z_sock) = create_ctrl_socketpair().unwrap();
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 30_000, // 30 ms recv timeout so 4 attempts finish in ~120 ms
        };
        unsafe {
            libc::setsockopt(
                host_sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let zpid = unsafe { libc::fork() };
        assert!(zpid >= 0);
        if zpid == 0 {
            drop(host_sock);
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            }
            // Keep z_sock open without replying, simulating a live-but-wedged Zygote.
            loop {
                unsafe { libc::pause() };
            }
        }
        drop(z_sock);

        let helper = HelperLaunch::Direct {
            exe: CString::new("/usr/libexec/appine/fake-zygote-wedged").unwrap(),
        };
        let client = ZygoteClient::from_parts(helper, zpid, host_sock);
        let shm = ShmMapping::create().unwrap();
        let (_hctrl, gctrl) = create_ctrl_socketpair().unwrap();

        let err = client
            .spawn(shm.fd.as_raw_fd(), gctrl.as_raw_fd(), false)
            .unwrap_err();
        assert_eq!(err, ZygoteSpawnErr::TimedOutAfterSend);
        // Live wedged Zygote must remain unkilled so existing children keep PR_SET_PDEATHSIG.
        assert_eq!(unsafe { libc::kill(zpid, 0) }, 0);

        // Subsequent spawn must bypass the wedged socket immediately without blocking or queuing.
        let t0 = std::time::Instant::now();
        let err2 = client
            .spawn(shm.fd.as_raw_fd(), gctrl.as_raw_fd(), false)
            .unwrap_err();
        assert_eq!(err2, ZygoteSpawnErr::ForkFailed(Errno::ETIMEDOUT));
        assert!(t0.elapsed() < std::time::Duration::from_millis(25));

        // Once the wedged Zygote actually dies, spawn reaps it cleanly and marks `reaped = true`
        // so Drop does not signal a potentially reused PID.
        unsafe {
            libc::kill(zpid, libc::SIGKILL);
        }
        let mut saw_dead = false;
        for _ in 0..100 {
            if matches!(
                client.spawn(shm.fd.as_raw_fd(), gctrl.as_raw_fd(), false),
                Err(ZygoteSpawnErr::TransportDead(Errno::EPIPE))
            ) {
                saw_dead = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(saw_dead, "expected TransportDead once wedged Zygote exited");
        assert!(client.reaped.load(Ordering::Acquire));
        drop(client);
    }

    #[test]
    fn native_slot_inline_path_out_roundtrip_and_version_check() {
        assert_eq!(NATIVE_SHM_VERSION, 4);
        let shm = ShmMapping::create().expect("create shm");
        assert_eq!(shm.hdr().version, 4);
        let slot = shm.slot(0);

        // Initially no inline path flag is set.
        assert!(slot.read_inline_path().is_none());

        // Populate a valid inline path (simulating guest.c safe_copy_cstr_from_guest).
        let sample = b"/usr/lib/libdemo.so";
        unsafe {
            let dst = std::ptr::addr_of_mut!((*slot.ptr).inline_path) as *mut u8;
            std::ptr::copy_nonoverlapping(sample.as_ptr(), dst, sample.len());
            std::ptr::addr_of_mut!((*slot.ptr).inline_path_len).write(sample.len() as u16);
            std::ptr::addr_of_mut!((*slot.ptr).inline_flags).write(INLINE_FLAG_PATH_VALID);
        }
        let (buf, len) = slot.read_inline_path().expect("valid inline path");
        assert_eq!(&buf[..len as usize], sample);

        // Boundary length 255 succeeds; 256 (>= NATIVE_INLINE_PATH_MAX) is rejected.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_path_len).write(255);
        }
        assert_eq!(slot.read_inline_path().map(|(_, l)| l), Some(255));
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_path_len).write(256);
        }
        assert!(slot.read_inline_path().is_none());

        // write_inline_resume publishes REPLY_FLAG_INLINE_OUT in CL0, 1 slice, and payload bytes.
        let payload = [0x5Au8; 128];
        slot.write_inline_resume(0, 0x2000_0000, &payload);
        unsafe {
            assert_eq!(std::ptr::addr_of!((*slot.ptr).action).read(), ACT_RESUME);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).ret).read(), 0);
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).reply_flags).read(),
                REPLY_FLAG_INLINE_OUT
            );
            assert_eq!(std::ptr::addr_of!((*slot.ptr).inline_out_cnt).read(), 1);
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).inline_out_slices[0]).read(),
                NativeInlineSlice::new(0x2000_0000, 0, 128)
            );
            let mut got = [0u8; 128];
            let src = std::ptr::addr_of!((*slot.ptr).inline_out).cast::<u8>();
            std::ptr::copy_nonoverlapping(src, got.as_mut_ptr(), 128);
            assert_eq!(got, payload);
        }

        // write_resume_reply / write_simple_reply clears CL0 reply_flags cleanly.
        slot.write_resume_reply(42);
        unsafe {
            assert_eq!(std::ptr::addr_of!((*slot.ptr).ret).read(), 42);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).reply_flags).read(), 0);
        }
    }

    #[test]
    fn inline_io_boundary_sizes_coalescing_and_multi_slice_limits() {
        let mut io = NativeInlineIo::default();
        let base_in = 0x10_0000u64;
        let base_out = 0x20_0000u64;

        // Input boundary sizes: 0, 1, NATIVE_INLINE_IN_MAX - 1, NATIVE_INLINE_IN_MAX (exact fit)
        // vs +1 (overflow fallback).
        let in_pattern: Vec<u8> = (0..=NATIVE_INLINE_IN_MAX)
            .map(|i| (i * 31 + 7) as u8)
            .collect();
        io.in_buf
            .extend_from_slice(&in_pattern[..NATIVE_INLINE_IN_MAX]);
        io.in_slices[0] = NativeInlineSlice::new(base_in, 0, NATIVE_INLINE_IN_MAX as u16);
        io.in_cnt = 1;

        assert!(!io.try_read(base_in, &mut []));
        let mut b1 = [0u8; 1];
        assert!(io.try_read(base_in, &mut b1));
        assert_eq!(b1[0], in_pattern[0]);
        let mut b_minus1 = vec![0u8; NATIVE_INLINE_IN_MAX - 1];
        assert!(io.try_read(base_in + 1, &mut b_minus1));
        assert_eq!(&b_minus1[..], &in_pattern[1..NATIVE_INLINE_IN_MAX]);
        let mut b_exact = vec![0u8; NATIVE_INLINE_IN_MAX];
        assert!(io.try_read(base_in, &mut b_exact));
        assert_eq!(&b_exact[..], &in_pattern[..NATIVE_INLINE_IN_MAX]);
        let mut b_over = vec![0u8; NATIVE_INLINE_IN_MAX + 1];
        assert!(!io.try_read(base_in, &mut b_over));

        // Output staging boundary sizes: 0, 1, NATIVE_INLINE_OUT_MAX - 1, NATIVE_INLINE_OUT_MAX
        // (exact fit) vs +1 (fallback).
        let out_pattern: Vec<u8> = (0..=NATIVE_INLINE_OUT_MAX)
            .map(|i| (i * 17 + 3) as u8)
            .collect();
        io.out_caps[0] = NativeInlineSlice::cap(base_out, NATIVE_INLINE_OUT_MAX as u16);
        io.out_cap_cnt = 1;

        assert!(!io.try_stage_write(base_out, &[]));
        // Any write attempt invalidates cached inputs.
        assert_eq!(io.in_cnt, 0);
        assert!(io.try_stage_write(base_out, &out_pattern[..1]));
        assert!(io.try_stage_write(base_out + 1, &out_pattern[1..NATIVE_INLINE_OUT_MAX]));
        // Contiguous writes coalesce into 1 slice totaling NATIVE_INLINE_OUT_MAX.
        assert_eq!(io.out_cnt, 1);
        assert_eq!(usize::from(io.out_used), NATIVE_INLINE_OUT_MAX);
        assert_eq!(io.out_slices[0].va, base_out);
        assert_eq!(io.out_slices[0].off, 0);
        assert_eq!(usize::from(io.out_slices[0].len), NATIVE_INLINE_OUT_MAX);
        assert_eq!(&io.out_buf[..], &out_pattern[..NATIVE_INLINE_OUT_MAX]);
        // One extra byte exceeds capacity -> rejects cleanly so caller flushes & falls back.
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
            NativeInlineSlice::new(0x10_0000, 0, 0), // zero length
            NativeInlineSlice::new(0x10_0000, (NATIVE_INLINE_IN_MAX - 6) as u16, 10), // off + len > NATIVE_INLINE_IN_MAX
            NativeInlineSlice::new(0x10_0000, u16::MAX, 16), // off + len > NATIVE_INLINE_IN_MAX
            NativeInlineSlice::new(GUEST_VA_LIMIT - 4, 0, 8), // straddles GUEST_VA_LIMIT
        ];
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(4);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices).write(bad_in);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(4);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_caps).write([
                NativeInlineSlice::cap(GUEST_VA_MIN - 1, 8),
                NativeInlineSlice::cap(0x10_0000, (NATIVE_INLINE_OUT_MAX + 1) as u16),
                NativeInlineSlice::cap(GUEST_VA_LIMIT, 16),
                NativeInlineSlice::cap(0x10_0000, 0),
            ]);
        }
        slot.load_inline_io(&mut io);
        assert_eq!(io.in_cnt, 0);
        assert_eq!(io.out_cap_cnt, 0);

        // 3. Overlapping SHM slices whose combined length exceeds NATIVE_INLINE_IN_MAX: first 2
        //    fit exactly (8192 + 8192 = 16384 B), 3rd and 4th are cleanly skipped without OOB.
        let half_in = (NATIVE_INLINE_IN_MAX / 2) as u16;
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::write_bytes(in_base, 0x5a, usize::from(half_in));
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(4);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices).write([
                NativeInlineSlice::new(0x10_0000, 0, half_in),
                NativeInlineSlice::new(0x20_0000, 0, half_in),
                NativeInlineSlice::new(0x30_0000, 0, 1),
                NativeInlineSlice::new(0x40_0000, 0, 16),
            ]);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(0);
        }
        slot.load_inline_io(&mut io);
        assert_eq!(io.in_cnt, 2);

        // 4. Anti-TOCTOU: mutating SHM payload AFTER `load_inline_io` must not affect `try_read`.
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::write_bytes(in_base, 0xee, usize::from(half_in));
        }
        let mut check = [0u8; 16];
        assert!(io.try_read(0x10_0000, &mut check));
        assert_eq!(check, [0x5a; 16]);
        assert!(!io.try_read(0x30_0000, &mut check[..1]));

        // 5. `write_inline_out` sets CL0 REPLY_FLAG_INLINE_OUT + payload; `write_simple_reply` clears it.
        let slices = [
            NativeInlineSlice::new(0x50_0000, 0, 11),
            NativeInlineSlice::default(),
            NativeInlineSlice::default(),
            NativeInlineSlice::default(),
        ];
        slot.write_inline_out(b"hello-world", &slices, 1);
        unsafe {
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).reply_flags).read(),
                REPLY_FLAG_INLINE_OUT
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
            assert_eq!(std::ptr::addr_of!((*slot.ptr).reply_flags).read(), 0);
        }
    }

    #[test]
    fn try_fast_native_pipe_rpc_roundtrip_bounds_and_fallbacks() {
        use crate::fd::oflags;
        use crate::pipe::PIPE_BUF;

        let shm = ShmMapping::create().expect("memfd shm");
        let slot = shm.slot(0);

        // Untrusted SHM validation on read_inline_in_slice and has_inline_out_cap.
        let mut scratch = [const { std::mem::MaybeUninit::<u8>::uninit() }; PIPE_BUF];
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(5);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(255);
        }
        assert!(
            slot.read_inline_in_slice(0x10_0000, &mut scratch[..4])
                .is_none()
        );
        assert!(!slot.has_inline_out_cap(0x10_0000, 4));

        // Non-8-byte aligned offset inside inline_in copies exact bytes; bad slices are skipped.
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::copy_nonoverlapping(b"abcdefg".as_ptr(), in_base.add(3), 7);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(2);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices).write([
                NativeInlineSlice::new(0x10_0000, 4094, 4), // off + len > 4096 (skipped)
                NativeInlineSlice::new(0x20_0000, 3, 7),
                NativeInlineSlice::default(),
                NativeInlineSlice::default(),
            ]);
        }
        let got = slot
            .read_inline_in_slice(0x20_0001, &mut scratch[..5])
            .expect("unaligned inline slice");
        assert_eq!(got, b"bcdef");
        assert!(
            slot.read_inline_in_slice(0x20_0000, &mut scratch[..8])
                .is_none()
        );

        // End-to-end try_fast_native_pipe_rpc with a real anonymous pipe.
        let mut k = crate::kernel::Kernel::new(Tier::Interpreter);
        let (proc_info, _, _) = crate::pseudo::tests::add_task(&mut k, 20, 0, true, b"");
        let task = k.tasks[&proc_info.pid].clone();
        let shared = Arc::new(Shared::new(k));
        let (rfd, wfd, fast) = {
            let mut state = task.state.borrow_mut();
            let cx = Cx::new(&shared, shared.lock(), &task, &mut state);
            let (rend, wend) = crate::pipe::PipeEnd::pair(crate::pipe::PIPE_CAPACITY);
            let rfd = cx
                .install_fd(
                    crate::fd::OpenFile::new(
                        crate::fd::FileKind::Pipe(rend),
                        oflags::O_RDONLY | oflags::O_NONBLOCK,
                    ),
                    false,
                )
                .unwrap();
            let wfd = cx
                .install_fd(
                    crate::fd::OpenFile::new(
                        crate::fd::FileKind::Pipe(wend),
                        oflags::O_WRONLY | oflags::O_NONBLOCK,
                    ),
                    false,
                )
                .unwrap();
            let fast = crate::syscall::fast::Fast::new(&shared, &task, cx.t);
            (rfd as u64, wfd as u64, fast)
        };
        let va_in = 0x30_0000u64;
        let va_out = 0x40_0000u64;

        // 1. Write without staged inline_in falls back cleanly without touching the pipe.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(0);
        }
        assert!(matches!(
            try_fast_native_pipe_rpc(&shared, &task, &fast, slot, 64, &[wfd, va_in, 8, 0, 0, 0]),
            FastNativeRpc::Fallback
        ));

        // 2. Write with staged inline_in (4096 B exact boundary) succeeds BKL-free.
        let payload: Vec<u8> = (0..PIPE_BUF).map(|i| (i * 29 + 3) as u8).collect();
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::copy_nonoverlapping(payload.as_ptr(), in_base, PIPE_BUF);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(1);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices[0]).write(NativeInlineSlice::new(
                va_in,
                0,
                PIPE_BUF as u16,
            ));
            slot.state().store(SLOT_REQ_READY, Ordering::Release);
        }
        assert!(matches!(
            try_fast_native_pipe_rpc(
                &shared,
                &task,
                &fast,
                slot,
                64,
                &[wfd, va_in, PIPE_BUF as u64, 0, 0, 0]
            ),
            FastNativeRpc::Handled
        ));
        assert_eq!(slot.state().load(Ordering::Acquire), SLOT_RESP_READY);
        unsafe {
            assert_eq!(std::ptr::addr_of!((*slot.ptr).action).read(), ACT_RESUME);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).ret).read(), PIPE_BUF as u64);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).inline_flags).read(), 0);
        }

        // 3. Read WITHOUT inline_out_cap (e.g. multi-threaded or MAP_SHARED/unwritable) falls back
        //    AND leaves all 4096 bytes intact in the pipe.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(0);
        }
        assert!(matches!(
            try_fast_native_pipe_rpc(&shared, &task, &fast, slot, 63, &[rfd, va_out, 64, 0, 0, 0]),
            FastNativeRpc::Fallback
        ));
        // Smaller out_cap than requested len also falls back without consuming.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(1);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_caps[0])
                .write(NativeInlineSlice::cap(va_out, 32));
        }
        assert!(matches!(
            try_fast_native_pipe_rpc(&shared, &task, &fast, slot, 63, &[rfd, va_out, 64, 0, 0, 0]),
            FastNativeRpc::Fallback
        ));

        // 4. Read WITH valid inline_out_cap succeeds BKL-free and stages exact bytes into SHM.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(1);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_caps[0])
                .write(NativeInlineSlice::cap(va_out, PIPE_BUF as u16));
            slot.state().store(SLOT_REQ_READY, Ordering::Release);
        }
        assert!(matches!(
            try_fast_native_pipe_rpc(
                &shared,
                &task,
                &fast,
                slot,
                63,
                &[rfd, va_out, PIPE_BUF as u64, 0, 0, 0]
            ),
            FastNativeRpc::Handled
        ));
        assert_eq!(slot.state().load(Ordering::Acquire), SLOT_RESP_READY);
        unsafe {
            assert_eq!(std::ptr::addr_of!((*slot.ptr).action).read(), ACT_RESUME);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).ret).read(), PIPE_BUF as u64);
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).reply_flags).read(),
                REPLY_FLAG_INLINE_OUT
            );
            assert_eq!(std::ptr::addr_of!((*slot.ptr).inline_out_cnt).read(), 1);
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).inline_out_slices[0]).read(),
                NativeInlineSlice::new(va_out, 0, PIPE_BUF as u16)
            );
            let mut got = vec![0u8; PIPE_BUF];
            let src = std::ptr::addr_of!((*slot.ptr).inline_out).cast::<u8>();
            std::ptr::copy_nonoverlapping(src, got.as_mut_ptr(), PIPE_BUF);
            assert_eq!(got, payload);
        }

        // 5. Empty pipe read, > 4096 B, 0-byte, and non-pipe fd all fall back cleanly.
        assert!(matches!(
            try_fast_native_pipe_rpc(&shared, &task, &fast, slot, 63, &[rfd, va_out, 64, 0, 0, 0]),
            FastNativeRpc::Fallback
        ));
        assert!(matches!(
            try_fast_native_pipe_rpc(
                &shared,
                &task,
                &fast,
                slot,
                64,
                &[wfd, va_in, 4097, 0, 0, 0]
            ),
            FastNativeRpc::Fallback
        ));
        assert!(matches!(
            try_fast_native_pipe_rpc(&shared, &task, &fast, slot, 64, &[wfd, va_in, 0, 0, 0, 0]),
            FastNativeRpc::Fallback
        ));
        assert!(matches!(
            try_fast_native_pipe_rpc(&shared, &task, &fast, slot, 64, &[99, va_in, 8, 0, 0, 0]),
            FastNativeRpc::Fallback
        ));
    }

    #[test]
    fn fork_unmap_barrier_orders_pre_fork_release_hold_before_fork_native() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let (proc, _gctrl) = make_test_proc(std::process::id() as i32);
        proc.mark_clean_exit();

        let mut kernel = crate::kernel::Kernel::new(Tier::Interpreter);
        let (p, _, _) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        let shared = Arc::new(Shared::new(kernel));
        let host_writers = crate::vfs::store::HostWriterState::new();
        let hold_id = {
            let k = shared.lock();
            let task = k.tasks[&p.pid].clone();
            let state = task.state.borrow();
            let mut mm = state.mm.borrow_mut();
            mm.set_native(std::process::id() as i32);
            let hold = Arc::new(crate::syscall::fast::OvlWritableMapHold::new(
                shared.ovl_stat_arc(),
            ));
            mm.native_alloc_ovl_hold(hold)
        };
        assert!(
            shared.ovl_stat().snapshot_epoch(&host_writers).is_none(),
            "active native OvlWritableMapHold must keep OverlayStatCache bypassed"
        );

        // Simulate `drain_released_holds` allocating `seq = 1` under `g_mem_lock` BEFORE
        // `ACT_FORK_PROC`, while `RPC_RELEASE_HOLD(hold_id, seq=1)` races with `execute_fork`.
        let fguard = ForkFlightGuard::begin(Arc::clone(&proc));
        let proc_rel = Arc::clone(&proc);
        let shared_rel = Arc::clone(&shared);
        let pid = p.pid;
        let rel_t = std::thread::spawn(move || {
            wait_unmap_fork_barrier(&proc_rel, 1);
            let k = shared_rel.lock();
            let _commit = UnmapCommitGuard::new(&proc_rel, 1);
            let task = k.tasks[&pid].clone();
            task.res
                .borrow()
                .mm
                .borrow_mut()
                .native_release_ovl_hold(hold_id);
        });

        // Publishing `fork_unmap_seq = 1` must let pre-fork `RPC_RELEASE_HOLD(seq = 1)` finish
        // and drop `hold_id` from parent `Mm` BEFORE `wait_pre_fork_unmaps_committed` returns.
        fguard.publish_unmap_seq(1);
        assert!(wait_pre_fork_unmaps_committed(&proc, 1));
        rel_t.join().unwrap();

        let child_mm = {
            let k = shared.lock();
            let task = k.tasks[&pid].clone();
            let state = task.state.borrow();
            let child = state
                .mm
                .borrow()
                .fork_native(Arc::new(AtomicI32::new(9999)));
            drop(fguard);
            child
        };

        assert!(
            shared.ovl_stat().snapshot_epoch(&host_writers).is_some(),
            "forked child must not inherit a pre-fork released OvlWritableMapHold"
        );
        drop(child_mm);
    }

    #[test]
    fn reply_exit_for_task_wakes_helper_slot_only_when_in_rpc_is_set() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let (proc, _gctrl) = make_test_proc(std::process::id() as i32);
        proc.mark_clean_exit();

        let mut kernel = crate::kernel::Kernel::new(Tier::Interpreter);
        let (p, _, _) = crate::pseudo::tests::add_task(&mut kernel, 20, 0, true, b"");
        let task = kernel.tasks[&p.pid].clone();
        // Simulate a multi-threaded native process with two live threads (`active_threads == 2`)
        // so `reply_exit` sends `ACT_EXIT_THREAD` with `clear_child_tid`.
        let sibling = NativeThread::new_clone_child(Arc::clone(&proc), 1, false);
        let mut main_nt = NativeThread::new_main(Arc::clone(&proc));
        let slot0 = proc.shm.slot(0);
        slot0.state().store(SLOT_REQ_READY, Ordering::Release);

        // With `in_rpc == false` (the pre-fix state during BKL-free fast-path panic),
        // `reply_exit` does not wake the helper slot.
        main_nt.in_rpc = false;
        main_nt.reply_exit(false, 0x2000_0000, &[]);
        assert_eq!(slot0.state().load(Ordering::Acquire), SLOT_REQ_READY);

        // Marking `in_rpc = true` before `reply_exit_for_task` (the fixed panic path) wakes the
        // helper thread cleanly with `ACT_EXIT_THREAD` and `aux0 = clear_child_tid`.
        main_nt.in_rpc = true;
        *task.native.borrow_mut() = Some(main_nt);
        let exit = reply_exit_for_task(&task, false, 0x2000_0000, &[]);
        assert!(matches!(exit, NativeExit::Exit));
        assert_eq!(slot0.state().load(Ordering::Acquire), SLOT_RESP_READY);
        unsafe {
            assert_eq!(
                std::ptr::addr_of!((*slot0.ptr).action).read(),
                ACT_EXIT_THREAD
            );
            assert_eq!(std::ptr::addr_of!((*slot0.ptr).aux0).read(), 0x2000_0000);
        }
        drop(sibling);
    }

    fn dispatch_test_syscall(cx: &mut Cx<'_>, cpu: &mut Cpu, nr: u64, args: [u64; 6]) -> i64 {
        let st = cpu.state_mut();
        st.x[8] = nr;
        st.x[..6].copy_from_slice(&args);
        let _ = syscall::dispatch(cx, cpu);
        cpu.state().x[0] as i64
    }

    fn reset_inline_io(cx: &Cx<'_>, setup: impl FnOnce(&mut NativeInlineIo)) {
        let mut borrow = cx.task.native_inline_io.borrow_mut();
        let io = borrow.get_or_insert_with(|| Box::new(NativeInlineIo::default()));
        io.clear_all();
        setup(io);
    }

    fn stage_in_slices(io: &mut NativeInlineIo, items: &[(u64, &[u8])]) {
        io.in_buf.clear();
        let mut off = 0usize;
        for (i, &(va, bytes)) in items.iter().enumerate() {
            io.in_buf.extend_from_slice(bytes);
            io.in_slices[i] = NativeInlineSlice::new(va, off as u16, bytes.len() as u16);
            off += bytes.len();
        }
        io.in_cnt = items.len() as u8;
    }

    fn stage_out_caps(io: &mut NativeInlineIo, caps: &[(u64, u16)]) {
        for (i, &(va, len)) in caps.iter().enumerate() {
            io.out_caps[i] = NativeInlineSlice::cap(va, len);
        }
        io.out_cap_cnt = caps.len() as u8;
    }

    fn encode_msghdr_and_iov2(
        iov_va: u64,
        iov0: (u64, u64),
        iov1: (u64, u64),
    ) -> ([u8; 56], [u8; 32]) {
        let mut mh = [0u8; 56];
        mh[16..24].copy_from_slice(&iov_va.to_le_bytes());
        mh[24..32].copy_from_slice(&2u64.to_le_bytes());
        let mut iovs = [0u8; 32];
        iovs[0..8].copy_from_slice(&iov0.0.to_le_bytes());
        iovs[8..16].copy_from_slice(&iov0.1.to_le_bytes());
        iovs[16..24].copy_from_slice(&iov1.0.to_le_bytes());
        iovs[24..32].copy_from_slice(&iov1.1.to_le_bytes());
        (mh, iovs)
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
        reset_inline_io(&cx, |io| {
            stage_in_slices(io, &[(rw_va, b"OLD_DATA")]);
            stage_out_caps(io, &[(rw_va, 64)]);
        });
        cx.task.native_inline_active.set(true);

        let mut buf = [0u8; 8];
        cx.read_user(UserSlice::new(rw_va, 8), &mut buf).unwrap();
        assert_eq!(&buf, b"OLD_DATA");

        // Stage two overlapping writes; order must make slice 1 overwrite bytes [4..8].
        cx.write_user(UserSlice::new(rw_va, 8), b"12345678")
            .unwrap();
        // A 0-byte write (e.g. `recvmsg` writing empty `msg_name`) must NOT flush staged writes.
        cx.write_user(UserSlice::new(rw_va + 64, 0), &[]).unwrap();
        assert!(cx.has_native_staged_out());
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
        reset_inline_io(&cx, |io| stage_out_caps(io, &[(ro_va, 64)]));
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
        // Sticky fault also prevents write_user_partial and 0-byte write_user from succeeding.
        assert_eq!(
            cx.write_user(UserSlice::new(rw_va, 0), &[]),
            Err(Errno::EFAULT)
        );
        assert_eq!(cx.write_user_partial(rw_va, b"PART"), 0);
        assert_eq!(cx.take_native_flush_fault(), Some(Errno::EFAULT));

        // 4. EFAULT propagation on unmapped guest buffer during `cx.unlocked(...)`.
        reset_inline_io(&cx, |io| stage_out_caps(io, &[(unmapped_va, 64)]));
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

        // Create a pipe via SYS_pipe2(59) and exercise write/read/ppoll with inline staging.
        let fds_va = mem;
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 59, [fds_va, 0, 0, 0, 0, 0]),
            0
        );
        let mut fd_raw = [0u8; 8];
        cx.mm()
            .read(UserSlice::new(fds_va, 8), &mut fd_raw)
            .unwrap();
        let rfd = i32::from_le_bytes(fd_raw[..4].try_into().unwrap()) as u64;
        let wfd = i32::from_le_bytes(fd_raw[4..8].try_into().unwrap()) as u64;

        let buf_va = mem + 64;
        // 1. Small write (4096 B) via inline_in: guest Mm holds zeros, inline_in holds real payload!
        let payload: Vec<u8> = (0..4096usize).map(|i| (i * 13 + 3) as u8).collect();
        reset_inline_io(&cx, |io| stage_in_slices(io, &[(buf_va, &payload)]));
        cx.task.native_inline_active.set(true);
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 64, [wfd, buf_va, 4096, 0, 0, 0]),
            4096
        );
        cx.task.native_inline_active.set(false);

        // 2. Small ppoll (1 pollfd) staged in BOTH inline_in and out_caps: revents staged inline!
        let pfd_va = mem + 16;
        let mut pfd_bytes = [0u8; 8];
        pfd_bytes[..4].copy_from_slice(&(rfd as i32).to_le_bytes());
        pfd_bytes[4..6].copy_from_slice(&libc::POLLIN.to_le_bytes());
        reset_inline_io(&cx, |io| {
            stage_in_slices(io, &[(pfd_va, &pfd_bytes)]);
            stage_out_caps(io, &[(pfd_va, 8)]);
        });
        cx.task.native_inline_active.set(true);
        // Zero timeout pointer (0) -> pipe already readable -> returns immediately with staged revents.
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 73, [pfd_va, 1, 0, 0, 8, 0]),
            1
        );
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
        reset_inline_io(&cx, |io| stage_out_caps(io, &[(buf_va, 4096)]));
        cx.task.native_inline_active.set(true);
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 63, [rfd, buf_va, 4096, 0, 0, 0]),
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
        reset_inline_io(&cx, |_| {});
        cx.task.native_inline_active.set(true);
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 64, [wfd, buf_va, 4097, 0, 0, 0]),
            4097
        );
        let big_dst = buf_va;
        cx.mm()
            .write(UserSlice::new(big_dst, 4097), &vec![0u8; 4097])
            .unwrap();
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 63, [rfd, big_dst, 4097, 0, 0, 0]),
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
            dispatch_test_syscall(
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
        let (mh, iovs) = encode_msghdr_and_iov2(iov_va, (p0_va, 5), (p1_va, 6));

        reset_inline_io(&cx, |io| {
            stage_in_slices(
                io,
                &[
                    (hdr_va, &mh),
                    (iov_va, &iovs),
                    (p0_va, b"hello"),
                    (p1_va, b"-world"),
                ],
            );
        });
        cx.task.native_inline_active.set(true);
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 211, [s0, hdr_va, 0, 0, 0, 0]),
            11
        );
        cx.task.native_inline_active.set(false);

        // recvmsg: msghdr + iov in inline_in, msghdr + p0 + p1 in out_caps.
        reset_inline_io(&cx, |io| {
            stage_in_slices(io, &[(hdr_va, &mh), (iov_va, &iovs)]);
            stage_out_caps(io, &[(hdr_va, 56), (p0_va, 5), (p1_va, 6)]);
        });
        cx.task.native_inline_active.set(true);
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 212, [s1, hdr_va, 0, 0, 0, 0]),
            11
        );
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
        reset_inline_io(&cx, |io| {
            stage_in_slices(io, &[(info_va, &sfi)]);
            stage_out_caps(io, &[(info_va, 56), (fences_va, 80)]);
        });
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
        reset_inline_io(&cx, |io| stage_out_caps(io, &[(stat_va, 128)]));
        cx.task.native_inline_active.set(true);
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 80, [rfd, stat_va, 0, 0, 0, 0]),
            0
        );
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

        // 1. Regression test for `scatter_partial` honoring sticky `flush_fault`:
        //    AF_UNIX SOCK_STREAM recvmsg with iov[0] (2048 B, RO) staged + iov[1] (2049 B, RW)
        //    overflowing 4096 B must NOT write iov[1] out of order and must return -EFAULT without
        //    consuming the queued stream bytes!
        let sp_va = rw_va;
        assert_eq!(
            dispatch_test_syscall(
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
            dispatch_test_syscall(&mut cx, &mut cpu, 64, [s0, rw_va + 256, 4097, 0, 0, 0]),
            4097
        );

        let hdr_va = rw_va + 64;
        let iov_va = rw_va + 128;
        let iov1_va = rw_va + 4096;
        cx.mm()
            .write(UserSlice::new(iov1_va, 2049), &vec![0x11u8; 2049])
            .unwrap();
        let (mh, iovs) = encode_msghdr_and_iov2(iov_va, (ro_va, 2048), (iov1_va, 2049));

        reset_inline_io(&cx, |io| {
            stage_in_slices(io, &[(hdr_va, &mh), (iov_va, &iovs)]);
            stage_out_caps(io, &[(ro_va, 2048), (iov1_va, 2049)]);
        });
        cx.task.native_inline_active.set(true);
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 212, [s1, hdr_va, 0, 0, 0, 0]),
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
        reset_inline_io(&cx, |io| {
            stage_in_slices(io, &[(pfd_va, &pfd)]);
            stage_out_caps(io, &[(pfd_va, 8)]);
        });
        // Queue an ignored signal so `pending.set() != 0` triggers the pre-`signal::deliver`
        // flush without terminating the test task.
        cx.task
            .pending
            .borrow_mut()
            .add(Signal::CHLD, SigInfo::kernel(), true);
        cx.task.native_inline_active.set(true);
        assert_eq!(
            dispatch_test_syscall(&mut cx, &mut cpu, 73, [pfd_va, 1, 0, 0, 8, 0]),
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
            vm_io.out_buf.extend_from_slice(b"FAILLATE");
            vm_io.out_slices[0] = NativeInlineSlice::new(GUEST_VA_LIMIT, 0, 4); // guaranteed EFAULT
            vm_io.out_slices[1] = NativeInlineSlice::new(good_va, 4, 4);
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

    #[test]
    fn dup_for_map_handles_sealed_memfd_and_readonly_files() {
        let dir = TempDir::new("appine-dup-for-map");
        let path = dir.0.join("rw.bin");
        std::fs::write(&path, b"hello").unwrap();

        // 1. Writable regular file with readonly_only=true reopens O_RDONLY without VA_FLAG_NO_WRITE.
        let rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let (ro_fd, no_write) = dup_for_map(rw.as_raw_fd(), true).unwrap();
        assert!(!no_write);
        let ro_fl = unsafe { libc::fcntl(ro_fd.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(ro_fl & libc::O_ACCMODE, libc::O_RDONLY);

        // 2. Already O_RDONLY file duplicates directly without VA_FLAG_NO_WRITE.
        let ro = std::fs::File::open(&path).unwrap();
        let (dup_ro, no_write_ro) = dup_for_map(ro.as_raw_fd(), true).unwrap();
        assert!(!no_write_ro);
        let dup_fl = unsafe { libc::fcntl(dup_ro.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(dup_fl & libc::O_ACCMODE, libc::O_RDONLY);

        // 3. Write-sealed memfd avoids /proc/self/fd reopen and requests MAP_FD_FLAG_NO_WRITE.
        let mfd_raw = unsafe {
            libc::memfd_create(
                c"appine-test-sealed".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(mfd_raw >= 0);
        let mfd = unsafe { OwnedFd::from_raw_fd(mfd_raw) };
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        assert_eq!(
            unsafe { libc::fcntl(mfd.as_raw_fd(), libc::F_ADD_SEALS, seals) },
            0
        );
        let (sealed_dup, sealed_no_write) = dup_for_map(mfd.as_raw_fd(), true).unwrap();
        assert!(sealed_no_write);
        let sealed_fl = unsafe { libc::fcntl(sealed_dup.as_raw_fd(), libc::F_GETFL) };
        assert_eq!(sealed_fl & libc::O_ACCMODE, libc::O_RDWR);

        // 4. Unsealed memfd succeeds: reopens O_RDONLY on desktop Linux (or flags NO_WRITE if
        //    reopen is disallowed / on Android).
        let unsealed = appine_hal::memfd(c"appine-test-unsealed").unwrap();
        let (unsealed_fd, unsealed_no_write) = dup_for_map(unsealed.as_raw_fd(), true).unwrap();
        let unsealed_fl = unsafe { libc::fcntl(unsealed_fd.as_raw_fd(), libc::F_GETFL) };
        if unsealed_no_write {
            assert_eq!(unsealed_fl & libc::O_ACCMODE, libc::O_RDWR);
        } else {
            assert_eq!(unsealed_fl & libc::O_ACCMODE, libc::O_RDONLY);
        }
    }

    #[test]
    fn task_sync_native_kick_bit_preserves_across_tid_publish_and_clears() {
        let mm = crate::mm::Mm::new();
        let cpu = unsafe { appine_engine::Cpu::new(mm.mmu()) };
        let sync = TaskSync {
            in_guest: AtomicBool::new(false),
            kicker: cpu.kicker(),
            entry: crate::task::KernelEntry::default(),
            native_host_ids: AtomicU64::new(0),
        };
        // In DBT mode (pid == 0), kick_native() is a read-only no-op and must not latch the bit.
        sync.kick_native();
        assert!(!sync.native_kick_pending());
        assert_eq!(sync.native_ids(), (0, 0));

        // Newly cloned thread registers (host_pid, 0) before helper publishes host_tid.
        sync.set_native_ids(4242, 0);
        assert_eq!(sync.native_ids(), (4242, 0));
        assert!(!sync.native_kick_pending());

        // Async kick arriving while tid == 0 latches NATIVE_KICK_BIT without sending tgkill(0).
        sync.kick_native();
        assert!(sync.native_kick_pending());
        assert_eq!(sync.native_ids(), (4242, 0));

        // Publishing host_tid for the same host_pid preserves the latched kick bit.
        sync.set_native_ids(4242, 4243);
        assert!(sync.native_kick_pending());
        assert_eq!(sync.native_ids(), (4242, 4243));

        // Explicit clear drops only the kick bit, leaving (pid, tid) intact.
        sync.clear_native_kick();
        assert!(!sync.native_kick_pending());
        assert_eq!(sync.native_ids(), (4242, 4243));

        // Switching to a new helper process (e.g. exec/fork) clears any stale kick bit.
        sync.set_native_ids(4242, 0);
        sync.kick_native();
        assert!(sync.native_kick_pending());
        sync.set_native_ids(5555, 5556);
        assert!(!sync.native_kick_pending());
        assert_eq!(sync.native_ids(), (5555, 5556));

        sync.clear_native_ids();
        assert!(!sync.native_kick_pending());
        assert_eq!(sync.native_ids(), (0, 0));
    }

    #[test]
    fn release_for_exit_frees_active_proc_slot_only_on_last_thread_without_double_drop() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let base = ACTIVE_PROCS.load(Ordering::Acquire);
        let (proc, _guest_ctrl) = make_test_proc(0);
        assert_eq!(ACTIVE_PROCS.load(Ordering::Acquire), base + 1);

        let mut main_thread = NativeThread::new_main(Arc::clone(&proc));
        let child_slot = proc.alloc_slot().expect("child slot");
        let mut child_thread = NativeThread::new_clone_child(Arc::clone(&proc), child_slot, true);

        // Exiting a shared CLONE_VM child must keep the parent's ACTIVE_PROCS slot reserved.
        child_thread.release_for_exit();
        drop(child_thread);
        assert_eq!(ACTIVE_PROCS.load(Ordering::Acquire), base + 1);

        // Exiting the last thread releases ACTIVE_PROCS immediately, even while `proc` is still
        // alive (mirroring `task::exit` holding `exiting_native` until after BKL release).
        main_thread.release_for_exit();
        assert_eq!(ACTIVE_PROCS.load(Ordering::Acquire), base);

        // Idempotent second release and subsequent NativeThread/NativeProc drops must not
        // underflow ACTIVE_PROCS.
        main_thread.release_for_exit();
        drop(main_thread);
        drop(proc);
        assert_eq!(ACTIVE_PROCS.load(Ordering::Acquire), base);
    }

    #[test]
    fn parse_host_status_and_smaps_rollup_usage_handles_swap_and_pss() {
        let status = "\
Name:\tguest\n\
VmRSS:\t  12340 kB\n\
RssAnon:\t  8192 kB\n\
RssFile:\t  2048 kB\n\
RssShmem:\t  2100 kB\n\
VmLck:\t     64 kB\n\
VmSwap:\t   4096 kB\n";
        let st = parse_host_status_kb(status);
        assert_eq!(st.vm_rss_kb, 12340);
        assert_eq!(st.rss_anon_kb, 8192);
        assert_eq!(st.rss_file_kb, 2048);
        assert_eq!(st.rss_shmem_kb, 2100);
        assert_eq!(st.vm_lck_kb, 64);
        assert_eq!(st.vm_swap_kb, 4096);
        assert!(st.has_split);

        let rollup = "\
00000000-ffffffff ---p 00000000 00:00 0 [rollup]\n\
Rss:               12340 kB\n\
Pss:                9000 kB\n\
Pss_Anon:           8000 kB\n\
Pss_File:            500 kB\n\
Pss_Shmem:           500 kB\n\
Swap:               4096 kB\n\
SwapPss:            2048 kB\n";
        let pss = parse_smaps_rollup_usage(rollup).expect("rollup parsed");
        assert_eq!(pss.anon, 8000 * 1024);
        assert_eq!(pss.shmem, 500 * 1024);
        assert_eq!(pss.swap, 2048 * 1024);

        // Missing SwapPss falls back to Swap; missing Pss_Anon/Pss_Shmem returns None.
        let rollup_no_swappss = "Pss_Anon: 100 kB\nPss_Shmem: 40 kB\nSwap: 16 kB\n";
        let pss2 = parse_smaps_rollup_usage(rollup_no_swappss).expect("rollup fallback");
        assert_eq!(pss2.swap, 16 * 1024);
        assert!(parse_smaps_rollup_usage("Rss: 100 kB\n").is_none());

        // Self-check against the live test process.
        let my_pid = std::process::id() as i32;
        let live = proc_memory_usage(my_pid).expect("self /proc/<pid>/status readable");
        assert!(live.anon + live.shmem > 0);
        if let Some(live_pss) = proc_memory_usage_pss(my_pid) {
            assert!(live_pss.anon + live_pss.shmem > 0);
        }
    }

    #[test]
    fn fork_burst_reservation_permits_fork_when_exec_cap_is_saturated() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let base = ACTIVE_PROCS.load(Ordering::Acquire);
        let cap = base + 2;
        assert_eq!(fork_burst_cap(0), 0);
        assert!(fork_burst_cap(2) >= 6);
        assert!(fork_burst_cap(16) <= 26);

        let r1 = ProcReservation::try_acquire(Some(cap)).expect("slot 1");
        let r2 = ProcReservation::try_acquire(Some(cap)).expect("slot 2");
        // Steady-state exec admission is now saturated.
        assert!(ProcReservation::try_acquire(Some(cap)).is_none());
        // An already-native process calling fork() still gets a transient burst slot while
        // preserving the child's explicit cap (`Some(cap)`).
        let rf = ProcReservation::try_acquire_for_fork(Some(cap)).expect("fork burst slot");
        assert_eq!(rf.explicit_cap(), Some(cap));
        assert_eq!(ACTIVE_PROCS.load(Ordering::Acquire), base + 3);
        drop(rf);
        drop(r2);
        drop(r1);
        assert_eq!(ACTIVE_PROCS.load(Ordering::Acquire), base);
    }

    #[test]
    fn shm_pool_recycles_resets_quarantines_pidfd_and_rejects_dirty_tail() {
        let fd_ino = |fd: RawFd| -> u64 {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::fstat(fd, &mut st) }, 0);
            #[allow(clippy::unnecessary_cast)]
            {
                st.st_ino as u64
            }
        };

        let pool: Mutex<Vec<PooledShm>> = Mutex::new(Vec::new());

        // 1. Acquire on empty pool creates fresh SHM with slot 0 IDLE and slot 1 FREE.
        let shm = acquire_shm_from(&pool).expect("fresh shm");
        let ino1 = fd_ino(shm.fd.as_raw_fd());
        assert_eq!(shm.slot(0).state().load(Ordering::Acquire), SLOT_IDLE);
        assert_eq!(shm.slot(1).state().load(Ordering::Acquire), SLOT_FREE);

        // 2. Dirty hdr and slots 0..=2, recycle with max_used_slot = 2, and verify reuse + reset.
        shm.hdr().id_valid.store(1, Ordering::Release);
        shm.hdr().hdr_flags.store(HDR_FLAG_MDWE, Ordering::Release);
        shm.hdr().unmap_tx_seq.store(77, Ordering::Release);
        for idx in 0..=2 {
            let slot = shm.slot(idx);
            slot.state().store(SLOT_REQ_READY, Ordering::Release);
            unsafe {
                std::ptr::addr_of_mut!((*slot.ptr).x[0]).write(0xdead_beef_u64 + idx as u64);
                std::ptr::addr_of_mut!((*slot.ptr).inline_flags).write(INLINE_FLAG_PATH_VALID);
                std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(2);
                std::ptr::addr_of_mut!((*slot.ptr).inline_out_cnt).write(1);
                std::ptr::addr_of_mut!((*slot.ptr).inline_in[0]).write(0xAA);
                std::ptr::addr_of_mut!((*slot.ptr).inline_out[NATIVE_INLINE_OUT_MAX - 1])
                    .write(0x55);
            }
        }
        recycle_shm_into(&pool, shm, None, 2);

        let reused = acquire_shm_from(&pool).expect("recycled shm");
        assert_eq!(
            fd_ino(reused.fd.as_raw_fd()),
            ino1,
            "expected same memfd inode"
        );
        assert_eq!(reused.slot_watermark, 2);
        assert_eq!(reused.hdr().magic, NATIVE_SHM_MAGIC);
        assert_eq!(reused.hdr().version, NATIVE_SHM_VERSION);
        assert_eq!(reused.hdr().id_valid.load(Ordering::Acquire), 0);
        assert_eq!(reused.hdr().hdr_flags.load(Ordering::Acquire), 0);
        assert_eq!(reused.hdr().unmap_tx_seq.load(Ordering::Acquire), 0);
        assert_eq!(reused.slot(0).state().load(Ordering::Acquire), SLOT_IDLE);
        assert_eq!(reused.slot(1).state().load(Ordering::Acquire), SLOT_FREE);
        assert_eq!(reused.slot(2).state().load(Ordering::Acquire), SLOT_FREE);
        unsafe {
            assert_eq!(std::ptr::addr_of!((*reused.slot(0).ptr).x[0]).read(), 0);
            assert_eq!(
                std::ptr::addr_of!((*reused.slot(2).ptr).inline_flags).read(),
                0
            );
            assert_eq!(
                std::ptr::addr_of!((*reused.slot(2).ptr).inline_in_cnt).read(),
                0
            );
            assert_eq!(
                std::ptr::addr_of!((*reused.slot(2).ptr).inline_out_cnt).read(),
                0
            );
        }

        // 3. Re-recycling the watermark=2 SHM from a single-threaded proc (max_used_slot = 0)
        //    preserves slot_watermark=2 so has_clean_tail still passes and reuses it.
        recycle_shm_into(&pool, reused, None, 0);
        let reused2 = acquire_shm_from(&pool).expect("reused with preserved watermark");
        assert_eq!(fd_ino(reused2.fd.as_raw_fd()), ino1);

        // 4. Dirtying a far slot beyond slot_watermark triggers has_clean_tail rejection.
        unsafe {
            std::ptr::addr_of_mut!((*reused2.slot(24).ptr).x[0]).write(0x1234_5678);
        }
        recycle_shm_into(&pool, reused2, None, 0);
        let fresh_after_dirty = acquire_shm_from(&pool).expect("fresh shm after dirty tail");
        assert_ne!(
            fd_ino(fresh_after_dirty.fd.as_raw_fd()),
            ino1,
            "dirty tail beyond watermark must not be reused"
        );
        drop(fresh_after_dirty);

        // 5. Oversized max_used_slot (> SHM_POOL_MAX_SLOT_TO_RETAIN) is dropped, not pooled.
        let big = ShmMapping::create().unwrap();
        recycle_shm_into(&pool, big, None, SHM_POOL_MAX_SLOT_TO_RETAIN + 1);
        assert!(lock_unpoison(&pool).is_empty());

        // 6. Capacity bound holds at SHM_POOL_CAP.
        for _ in 0..(SHM_POOL_CAP + 3) {
            let s = ShmMapping::create().unwrap();
            recycle_shm_into(&pool, s, None, 0);
        }
        assert_eq!(lock_unpoison(&pool).len(), SHM_POOL_CAP);
        lock_unpoison(&pool).clear();

        // 7. pidfd quarantine: live child blocks reuse; exited child unblocks reuse immediately.
        let cpid = unsafe { libc::fork() };
        assert!(cpid >= 0);
        if cpid == 0 {
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                loop {
                    libc::pause();
                }
            }
        }
        let raw_pfd = unsafe { libc::syscall(libc::SYS_pidfd_open, cpid, 0u32) } as RawFd;
        if raw_pfd >= 0 {
            let pfd = unsafe { OwnedFd::from_raw_fd(raw_pfd) };
            let qshm = ShmMapping::create().unwrap();
            let qino = fd_ino(qshm.fd.as_raw_fd());
            recycle_shm_into(&pool, qshm, Some(pfd), 0);

            // While child is alive, acquire must NOT return the quarantined SHM.
            let other = acquire_shm_from(&pool).unwrap();
            assert_ne!(fd_ino(other.fd.as_raw_fd()), qino);
            drop(other);
            assert_eq!(lock_unpoison(&pool).len(), 1);

            // Kill and reap child; pidfd becomes POLLIN and acquire immediately reuses qino.
            unsafe {
                libc::kill(cpid, libc::SIGKILL);
                let mut st: libc::c_int = 0;
                libc::waitpid(cpid, &mut st, 0);
            }
            let reclaimed = acquire_shm_from(&pool).unwrap();
            assert_eq!(
                fd_ino(reclaimed.fd.as_raw_fd()),
                qino,
                "quarantined shm must be reused once pidfd reports exited"
            );
            drop(reclaimed);
        } else {
            unsafe {
                libc::kill(cpid, libc::SIGKILL);
                let mut st: libc::c_int = 0;
                libc::waitpid(cpid, &mut st, 0);
            }
        }
    }

    #[test]
    fn boot_batch_builder_deduplicates_fds_and_stages_inline_stack() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let (proc, gctrl) = make_test_proc(0);

        let dir = TempDir::new("appine-boot-batch-test");
        let f1_path = dir.join("main.elf");
        let f2_path = dir.join("ld.so");
        std::fs::write(&f1_path, b"main-elf-bytes").unwrap();
        std::fs::write(&f2_path, b"interp-bytes").unwrap();
        let f1 = std::fs::File::open(&f1_path).unwrap();
        let f2 = std::fs::File::open(&f2_path).unwrap();

        let stack_payload = b"hello-inline-stack-payload-1234567890";
        proc.shm.slot(0).write_boot_inline_stack(stack_payload);

        let mut batch = BootBatchBuilder::new();
        let seg_msg = |vaddr: u64, flags: u32| BootMsg {
            cmd: BOOT_CMD_MAP_SEG,
            prot: libc::PROT_READ as u32,
            vaddr,
            memsz: 4096,
            file_off: 0,
            filesz: 4096,
            aux0: u64::from(flags),
            aux1: BOOT_FD_NONE,
        };
        batch
            .push_seg(&proc, seg_msg(0x40_0000, 0), BootSegBacking::Host(&f1))
            .unwrap();
        batch
            .push_seg(&proc, seg_msg(0x41_0000, 0), BootSegBacking::Host(&f1))
            .unwrap();
        batch
            .push_seg(&proc, seg_msg(0x38_0000_0000, 0), BootSegBacking::Host(&f2))
            .unwrap();
        batch
            .push_seg(
                &proc,
                seg_msg(0x38_0001_0000, BOOT_MAP_FLAG_EXEC_MEMFD),
                BootSegBacking::Host(&f2),
            )
            .unwrap();
        batch
            .push_seg(&proc, seg_msg(0x42_0000, 0), BootSegBacking::Host(&f1))
            .unwrap();
        batch
            .push_seg(
                &proc,
                seg_msg(0x3f_f7fe_0000, BOOT_MAP_FLAG_VVAR),
                BootSegBacking::None,
            )
            .unwrap();
        batch
            .push_msg(
                &proc,
                BootMsg {
                    cmd: BOOT_CMD_MAP_STACK,
                    prot: (libc::PROT_READ | libc::PROT_WRITE) as u32,
                    vaddr: STACK_TOP - STACK_SIZE,
                    memsz: STACK_SIZE,
                    file_off: 0,
                    filesz: 0,
                    aux0: STACK_TOP - 64,
                    aux1: stack_payload.len() as u64,
                },
            )
            .unwrap();
        batch
            .push_msg(
                &proc,
                BootMsg {
                    cmd: BOOT_CMD_GO,
                    prot: BOOT_GO_FLAG_FAST_SVC,
                    vaddr: 0x40_1000,
                    memsz: STACK_TOP - 64,
                    file_off: 0x43_0000,
                    filesz: MMAP_TOP,
                    aux0: 1,
                    aux1: SIGRET_STUB_VA,
                },
            )
            .unwrap();
        assert!(batch.used_exec_memfd);

        // Flush without ACK so we can inspect the exact single SOCK_SEQPACKET datagram on gctrl.
        batch.flush(&proc, false).unwrap();

        let mut msgs = [BootMsg::default(); 16];
        let mut cbuf = [0u8; 128];
        let mut iov = libc::iovec {
            iov_base: msgs.as_mut_ptr().cast(),
            iov_len: std::mem::size_of_val(&msgs),
        };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = cbuf.as_mut_ptr().cast();
        hdr.msg_controllen = cbuf.len() as _;
        let n = unsafe { libc::recvmsg(gctrl.as_raw_fd(), &mut hdr, libc::MSG_CMSG_CLOEXEC) };
        assert_eq!(n as usize, 8 * std::mem::size_of::<BootMsg>());

        let mut received_fds = Vec::new();
        unsafe {
            let mut cm = libc::CMSG_FIRSTHDR(&hdr);
            while !cm.is_null() {
                if (*cm).cmsg_level == libc::SOL_SOCKET && (*cm).cmsg_type == libc::SCM_RIGHTS {
                    let data_len = (*cm).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    let cnt = data_len / std::mem::size_of::<RawFd>();
                    let ptr = libc::CMSG_DATA(cm);
                    for i in 0..cnt {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            ptr.add(i * std::mem::size_of::<RawFd>()),
                            (&mut fd as *mut RawFd).cast::<u8>(),
                            std::mem::size_of::<RawFd>(),
                        );
                        received_fds.push(OwnedFd::from_raw_fd(fd));
                    }
                }
                cm = libc::CMSG_NXTHDR(&hdr, cm);
            }
        }
        assert_eq!(received_fds.len(), 2, "5 segment FDs must deduplicate to 2");
        assert_eq!(msgs[0].aux1, 0);
        assert_eq!(msgs[1].aux1, 0);
        assert_eq!(msgs[2].aux1, 1);
        assert_eq!(msgs[3].aux1, 1);
        assert_eq!(msgs[4].aux1, 0);
        assert_eq!(msgs[5].aux1, BOOT_FD_NONE);
        assert_eq!(msgs[6].cmd, BOOT_CMD_MAP_STACK);
        assert_eq!(msgs[6].aux1, stack_payload.len() as u64);
        assert_eq!(msgs[7].cmd, BOOT_CMD_GO);

        // Verify staged inline stack bytes in slots[0].inline_in match verbatim.
        let mut staged = vec![0u8; stack_payload.len()];
        unsafe {
            let src = std::ptr::addr_of!((*proc.shm.slot(0).ptr).inline_in).cast::<u8>();
            volatile_copy_from_shm(src, &mut staged);
        }
        assert_eq!(staged.as_slice(), stack_payload);

        // Exceeding BOOT_BATCH_MAX_MSGS auto-flushes the first chunk cleanly.
        for i in 0..(BOOT_BATCH_MAX_MSGS + 2) {
            batch
                .push_seg(
                    &proc,
                    seg_msg(0x50_0000 + (i as u64) * 4096, BOOT_MAP_FLAG_VVAR),
                    BootSegBacking::None,
                )
                .unwrap();
        }
        batch.flush(&proc, false).unwrap();

        let mut chunk1 = vec![BootMsg::default(); BOOT_BATCH_MAX_MSGS];
        let mut chunk2 = vec![BootMsg::default(); 4];
        let n1 = unsafe {
            libc::recv(
                gctrl.as_raw_fd(),
                chunk1.as_mut_ptr().cast(),
                std::mem::size_of_val(chunk1.as_slice()),
                0,
            )
        };
        let n2 = unsafe {
            libc::recv(
                gctrl.as_raw_fd(),
                chunk2.as_mut_ptr().cast(),
                std::mem::size_of_val(chunk2.as_slice()),
                0,
            )
        };
        assert_eq!(
            n1 as usize,
            BOOT_BATCH_MAX_MSGS * std::mem::size_of::<BootMsg>()
        );
        assert_eq!(n2 as usize, 2 * std::mem::size_of::<BootMsg>());
    }

    #[test]
    fn zygote_premap_vdso_protocol_roundtrip_and_validation() {
        let (host_sock, z_sock) = create_ctrl_socketpair().unwrap();
        let zpid = unsafe { libc::fork() };
        assert!(zpid >= 0);
        if zpid == 0 {
            drop(host_sock);
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            }
            let fd = z_sock.as_raw_fd();
            let mut req = ZygotePremapReq::default();
            let req_bytes = unsafe {
                std::slice::from_raw_parts_mut(
                    (&mut req as *mut ZygotePremapReq).cast::<u8>(),
                    std::mem::size_of::<ZygotePremapReq>(),
                )
            };
            if let Ok(Some(vdso_fd)) = recv_ctrl_exact_with_optional_fd(fd, req_bytes) {
                drop(vdso_fd);
                let ok = req.magic == ZYGOTE_MAGIC
                    && req.cmd == ZYGOTE_CMD_PREMAP_VDSO
                    && req.vdso_len > 0
                    && req.vdso_base < GUEST_VA_LIMIT
                    && (req.vdso_flags & ZYGOTE_PREMAP_FLAG_VDSO_PATCHED) != 0
                    && req
                        .vdso_clock_offs
                        .iter()
                        .all(|&o| (o & 3) == 0 && u64::from(o) + 12 <= req.vdso_len);
                let resp = ZygotePremapResp {
                    err: if ok { 0 } else { libc::EINVAL },
                    memfd_exec_blocked: 0,
                    hello: BootHello {
                        magic: NATIVE_SHM_MAGIC,
                        version: NATIVE_SHM_VERSION,
                        host_pid: 0,
                        host_tid: 0,
                        hwcap: 0x1234,
                        hwcap2: 0x5678,
                        host_vdso: GUEST_VA_LIMIT + 0x10000,
                        helper_base: GUEST_VA_LIMIT + 0x20000,
                    },
                };
                let resp_bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&resp as *const ZygotePremapResp).cast::<u8>(),
                        std::mem::size_of::<ZygotePremapResp>(),
                    )
                };
                let _ = send_ctrl_fds(fd, resp_bytes, &[]);
            }
            loop {
                unsafe { libc::pause() };
            }
        }
        drop(z_sock);

        let helper = HelperLaunch::Direct {
            exe: CString::new("/usr/libexec/appine/fake-zygote-premap").unwrap(),
        };
        let mut client = ZygoteClient::from_parts(helper, zpid, host_sock);
        let hello = client
            .premap_vdso(host_page_size())
            .expect("premap_vdso roundtrip");
        assert_eq!(hello.hwcap, 0x1234);
        assert_eq!(hello.hwcap2, 0x5678);
        assert!(client.premap_hello.is_some());
        // Second call is an idempotent cached hit (no second socket message sent).
        let hello2 = client.premap_vdso(host_page_size()).unwrap();
        assert_eq!(hello2.helper_base, hello.helper_base);
        drop(client);

        // validate_boot_hello rejects helper_base < GUEST_VA_LIMIT and bad magic/version.
        let mut bad = hello;
        bad.helper_base = GUEST_VA_LIMIT - 4096;
        assert!(validate_boot_hello(&bad).is_err());
        bad = hello;
        bad.magic ^= 1;
        assert!(validate_boot_hello(&bad).is_err());
        bad = hello;
        bad.version = NATIVE_SHM_VERSION + 1;
        assert!(validate_boot_hello(&bad).is_err());
    }

    #[test]
    fn vdso_fast_svc_patching_encodes_sigret_stub_branches_and_preserves_sigreturn() {
        let host_page = host_page_size();
        let img = crate::vdso::svc_image();
        let clocks = crate::vdso::clocks();
        let sigret = crate::vdso::sigreturn_offset() as usize;
        let len = (img.len() as u64).next_multiple_of(host_page);
        let vdso_base = SIGRET_STUB_VA - len;

        let (patched, offs) =
            build_patched_vdso_bytes(img, clocks, vdso_base).expect("build_patched_vdso_bytes");
        assert_eq!(patched.len(), img.len());
        // __kernel_rt_sigreturn must remain completely untouched (`mov x8, #139; svc #0`).
        assert_eq!(&patched[sigret..sigret + 8], &img[sigret..sigret + 8]);

        for (i, &(off, _nr)) in clocks.iter().enumerate() {
            assert_eq!(u64::from(offs[i]), off);
            let o = off as usize;
            // `movz x8, #nr` (+0) and `ret` (+8) stay intact; `svc #0` (+4) becomes `b stub_i`.
            assert_eq!(&patched[o..o + 4], &img[o..o + 4]);
            assert_eq!(&patched[o + 8..o + 12], &img[o + 8..o + 12]);
            let got = u32::from_le_bytes(patched[o + 4..o + 8].try_into().unwrap());
            assert_ne!(got, INSN_SVC0);
            let site_va = vdso_base + off + 4;
            let stub_va = SIGRET_STUB_VA + NATIVE_VDSO_STUBS_OFF + (i as u64) * 32;
            let expected = encode_arm64_branch(false, site_va as i64, stub_va as i64);
            assert_eq!(got, expected);
            // Exact ret_pc preserves vdso::clock_stub_at matching.
            assert_eq!(site_va + 4, vdso_base + off + 8);
        }

        // Fast vs unpatched guest_vdso_layout produce identical VA bounds and distinct memfds.
        let fast = guest_vdso_layout(host_page, true).unwrap();
        let plain = guest_vdso_layout(host_page, false).unwrap();
        assert!(fast.patched);
        assert!(!plain.patched);
        assert_eq!(fast.vdso_base, plain.vdso_base);
        assert_eq!(fast.vdso_len, plain.vdso_len);
        assert_eq!(fast.vvar_base, plain.vvar_base);
        assert_eq!(fast.vvar_len, plain.vvar_len);
        assert_ne!(fast.vdso_fd, plain.vdso_fd);
    }

    #[test]
    fn boot_batch_pipelined_nonblocking_e2big_fd_identity_cache_and_fallback() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);
        let dir = TempDir::new("appine-t9-pipeline-test");
        let f1_path = dir.join("seg1.bin");
        let f2_path = dir.join("seg2.bin");
        std::fs::write(&f1_path, vec![0x11u8; 8192]).unwrap();
        std::fs::write(&f2_path, vec![0x22u8; 4096]).unwrap();
        let f1 = std::fs::File::open(&f1_path).unwrap();
        let f2 = std::fs::File::open(&f2_path).unwrap();

        // 1. FdIdentityCache deduplicates per-FD lookups and rejects invalid FDs.
        let mut fd_cache = FdIdentityCache::new();
        let id1_a = fd_cache.get_or_stat(f1.as_raw_fd()).expect("stat f1");
        let id1_b = fd_cache.get_or_stat(f1.as_raw_fd()).expect("cached f1");
        let id2 = fd_cache.get_or_stat(f2.as_raw_fd()).expect("stat f2");
        assert_eq!(id1_a, id1_b);
        assert_ne!(id1_a.ino, id2.ino);
        assert_eq!(id1_a.file_size, 8192);
        assert_eq!(id2.file_size, 4096);
        assert!(fd_cache.get_or_stat(-1).is_none());

        // 2. Buffered single-datagram mode (`flush_sock = None`) returns E2BIG instead of
        //    partially flushing when exceeding BOOT_BATCH_MAX_MSGS.
        let seg_msg = |vaddr: u64| BootMsg {
            cmd: BOOT_CMD_MAP_SEG,
            prot: libc::PROT_READ as u32,
            vaddr,
            memsz: 4096,
            file_off: 0,
            filesz: 4096,
            aux0: 0,
            aux1: BOOT_FD_NONE,
        };
        let mut overflow_batch = BootBatchBuilder::new();
        for i in 0..BOOT_BATCH_MAX_MSGS {
            overflow_batch
                .push_seg_to_sock(
                    None,
                    seg_msg(0x40_0000 + (i as u64) * 4096),
                    BootSegBacking::None,
                )
                .unwrap();
        }
        assert_eq!(
            overflow_batch.push_seg_to_sock(None, seg_msg(0x90_0000), BootSegBacking::None),
            Err(Errno::E2BIG)
        );

        // 3. try_flush_nonblocking queues a single datagram + deduplicated FDs before any reader.
        let (host_ctrl, guest_ctrl) = create_ctrl_socketpair().unwrap();
        let mut batch = BootBatchBuilder::new();
        batch
            .push_seg_to_sock(None, seg_msg(0x40_0000), BootSegBacking::Host(&f1))
            .unwrap();
        batch
            .push_seg_to_sock(None, seg_msg(0x41_0000), BootSegBacking::Host(&f1))
            .unwrap();
        batch
            .push_seg_to_sock(None, seg_msg(0x42_0000), BootSegBacking::Host(&f2))
            .unwrap();
        assert!(batch.try_flush_nonblocking(host_ctrl.as_raw_fd()).unwrap());
        assert!(batch.msgs.is_empty());

        let mut recv_msgs = [BootMsg::default(); 4];
        let mut cbuf = [0u8; 64];
        let mut iov = libc::iovec {
            iov_base: recv_msgs.as_mut_ptr().cast(),
            iov_len: std::mem::size_of_val(&recv_msgs),
        };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = cbuf.as_mut_ptr().cast();
        hdr.msg_controllen = cbuf.len() as _;
        let n = unsafe {
            libc::recvmsg(
                guest_ctrl.as_raw_fd(),
                &mut hdr,
                libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT,
            )
        };
        assert_eq!(n as usize, 3 * std::mem::size_of::<BootMsg>());
        assert_eq!(recv_msgs[0].aux1, 0);
        assert_eq!(recv_msgs[1].aux1, 0);
        assert_eq!(recv_msgs[2].aux1, 1);
        unsafe {
            let mut cm = libc::CMSG_FIRSTHDR(&hdr);
            while !cm.is_null() {
                if (*cm).cmsg_level == libc::SOL_SOCKET && (*cm).cmsg_type == libc::SCM_RIGHTS {
                    let cnt = ((*cm).cmsg_len as usize - libc::CMSG_LEN(0) as usize)
                        / std::mem::size_of::<RawFd>();
                    assert_eq!(cnt, 2);
                    for i in 0..cnt {
                        let mut fd: RawFd = -1;
                        std::ptr::copy_nonoverlapping(
                            libc::CMSG_DATA(cm).add(i * std::mem::size_of::<RawFd>()),
                            (&mut fd as *mut RawFd).cast::<u8>(),
                            std::mem::size_of::<RawFd>(),
                        );
                        libc::close(fd);
                    }
                }
                cm = libc::CMSG_NXTHDR(&hdr, cm);
            }
        }

        // 4. Pre-fetched FileIdentity exec cache hits work and concurrent file changes on miss
        //    are still rejected by post-read fstat verification.
        let cache = Mutex::new(ExecMemfdCache::new(8, 1024 * 1024));
        let epoch = AtomicU64::new(1);
        let m1 = exec_memfd_get_or_create_with_id_in(
            &cache,
            &epoch,
            f1.as_raw_fd(),
            Some(id1_a),
            0,
            4096,
            1,
        )
        .expect("populate with pre-fetched FileIdentity");
        let m2 = exec_memfd_get_or_create_with_id_in(
            &cache,
            &epoch,
            f1.as_raw_fd(),
            Some(id1_a),
            0,
            4096,
            1,
        )
        .expect("cache hit with pre-fetched FileIdentity");
        assert!(Arc::ptr_eq(&m1.fd, &m2.fd));
        let mut stale_id = id2;
        stale_id.mtime_sec = stale_id.mtime_sec.wrapping_sub(10);
        assert_eq!(
            exec_memfd_get_or_create_with_id_in(
                &cache,
                &epoch,
                f2.as_raw_fd(),
                Some(stale_id),
                0,
                4096,
                1,
            )
            .unwrap_err(),
            Errno::EAGAIN,
            "stale pre-fetched FileIdentity must fail post-read fstat check on cache miss"
        );

        // 5. Pipelined fallback when --zygote crashes discards the pre-enqueued channel so the
        //    direct-spawn fallback receives a brand-new, empty socket.
        use std::os::unix::fs::PermissionsExt;
        let crash_script = dir.join("crash_zygote.sh");
        std::fs::write(
            &crash_script,
            "#!/bin/sh\nif [ \"$1\" = \"--zygote\" ]; then exit 1; fi\nexec sleep 5\n",
        )
        .unwrap();
        std::fs::set_permissions(&crash_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let crash_launch = HelperLaunch::Direct {
            exe: CString::new(crash_script.to_str().unwrap()).unwrap(),
        };
        let channels = alloc_helper_channels().unwrap();
        let mut pre_batch = BootBatchBuilder::new();
        pre_batch
            .push_seg_to_sock(None, seg_msg(0x40_0000), BootSegBacking::None)
            .unwrap();
        assert!(
            pre_batch
                .try_flush_nonblocking(channels.host_ctrl.as_raw_fd())
                .unwrap()
        );
        let spawned =
            spawn_helper_process(&crash_launch, true, false, host_page_size(), channels, true)
                .expect("direct fallback after pipelined zygote crash");
        assert!(spawned.direct_child);
        assert!(!spawned.pipelined_sent);
        assert!(spawned.zygote_hello.is_none());
        let mut peek = [0u8; 4];
        let pr = unsafe {
            libc::recv(
                spawned.host_ctrl.as_raw_fd(),
                peek.as_mut_ptr().cast(),
                peek.len(),
                libc::MSG_DONTWAIT,
            )
        };
        assert!(pr < 0 && last_errno(0) == Errno::EAGAIN);
        unsafe {
            libc::kill(spawned.host_pid, libc::SIGKILL);
            let mut st: libc::c_int = 0;
            libc::waitpid(spawned.host_pid, &mut st, 0);
        }
        drop(spawned.host_ctrl);
    }

    #[test]
    fn t10_inline_out_cap_flags_fast_tty_ppoll_net_and_ro_regs_delta() {
        use crate::fd::oflags;

        // 1. Out-cap flag filtering in SlotRef::load_inline_io, has_inline_out_cap,
        //    NativeInlineIo::try_stage_write, and invalidate_unlocked_mt_caps.
        let shm = ShmMapping::create().expect("memfd shm");
        let slot = shm.slot(0);
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(3);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_caps).write([
                NativeInlineSlice::cap_with_flags(0x10_0000, 64, INLINE_OUT_CAP_PROBED),
                NativeInlineSlice::cap_with_flags(
                    0x20_0000,
                    64,
                    INLINE_OUT_CAP_STATELESS | 0x8000_0000,
                ),
                NativeInlineSlice::cap_with_flags(0x30_0000, 64, INLINE_OUT_CAP_MT_NONSTREAM),
                NativeInlineSlice::default(),
            ]);
        }
        // Only PROBED satisfies has_inline_out_cap (used by pipe reads & ppoll timeout writeback).
        assert!(slot.has_inline_out_cap(0x10_0000, 64));
        assert!(!slot.has_inline_out_cap(0x20_0000, 64));
        assert!(!slot.has_inline_out_cap(0x30_0000, 64));

        let mut io = NativeInlineIo::default();
        slot.load_inline_io(&mut io);
        assert_eq!(io.out_cap_cnt, 3);
        assert!(io.out_caps[0].is_probed_out_cap());
        assert!(io.out_caps[1].is_stateless_out_cap());
        assert!(!io.out_caps[1].is_mt_nonstream_out_cap());
        assert!(io.out_caps[2].is_mt_nonstream_out_cap());

        // MT_NONSTREAM is rejected while allow_mt_nonstream == false, accepted when true.
        assert!(io.try_stage_write(0x10_0000, b"probed"));
        assert!(io.try_stage_write(0x20_0000, b"stateless"));
        assert!(!io.try_stage_write(0x30_0000, b"blocked"));
        io.allow_mt_nonstream = true;
        assert!(io.try_stage_write(0x30_0000, b"allowed"));

        // invalidate_unlocked_mt_caps keeps STATELESS + (MT_NONSTREAM iff allow_mt_nonstream).
        io.invalidate_unlocked_mt_caps();
        assert_eq!(io.out_cap_cnt, 2);
        assert!(io.out_caps[0].is_stateless_out_cap());
        assert!(io.out_caps[1].is_mt_nonstream_out_cap());
        io.allow_mt_nonstream = false;
        io.invalidate_unlocked_mt_caps();
        assert_eq!(io.out_cap_cnt, 1);
        assert!(io.out_caps[0].is_stateless_out_cap());

        // 2. End-to-end try_fast_native_ppoll_rpc + try_fast_native_tty_write{,v}_rpc +
        //    try_fast_native_net_rpc + O(1) incremental Fast::ro_regs delta.
        let mut k = crate::kernel::Kernel::new(Tier::Interpreter);
        let (proc_info, _, _) = crate::pseudo::tests::add_task(&mut k, 30, 0, true, b"");
        let task = k.tasks[&proc_info.pid].clone();
        task.native_exec.set(true);
        let shared = Arc::new(Shared::new(k));

        let (rd_fd, wr_fd, master_tty, slave_fd, sock_fd, mut fast) = {
            let k = shared.lock();
            let mut state = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut state);
            let (r, w) = crate::pipe::PipeEnd::pair(65536);
            let rd = cx
                .install_fd(
                    crate::fd::OpenFile::new(crate::fd::FileKind::Pipe(r), oflags::O_RDONLY),
                    false,
                )
                .unwrap();
            let wr = cx
                .install_fd(
                    crate::fd::OpenFile::new(crate::fd::FileKind::Pipe(w), oflags::O_WRONLY),
                    false,
                )
                .unwrap();
            // Seed 4 bytes into pipe so rd is POLLIN-ready.
            let p_file = cx.fds().get(wr).unwrap();
            if let crate::fd::FileKind::Pipe(end) = &p_file.borrow().kind {
                end.pipe.borrow_mut().write(b"ping", true);
            }
            // Foreground PTY slave for tty_write / tty_writev fast RPC.
            let tgid = cx.tgid();
            let cid = crate::terminal::open(cx.k(), crate::tty::Winsize::default());
            let (slave, tty) = crate::terminal::attach(cx.k(), cid, tgid).unwrap();
            let sfd = cx.install_fd(slave, false).unwrap();
            // Unconnected non-blocking TCP socket for getpeername(-ENOTCONN).
            let raw_sock = appine_hal::net::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
            .unwrap();
            let sock = crate::net::InetSocket::new(raw_sock, libc::AF_INET, libc::SOCK_STREAM);
            let sfile = crate::fd::OpenFile::new(
                crate::fd::FileKind::Socket(Rc::new(crate::cell::RefCell::new(
                    crate::net::Socket::Inet(sock),
                ))),
                oflags::O_RDWR | oflags::O_NONBLOCK,
            );
            sfile.borrow().sync_fast_flags();
            let sock_fd = cx.install_fd(sfile, false).unwrap();
            let fast = crate::syscall::fast::Fast::new(&shared, cx.task, cx.t);
            (rd, wr, tty, sfd, sock_fd, fast)
        };

        // 2a. BKL-free tty write (64) and writev (66).
        let msg = b"hello-tty";
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::copy_nonoverlapping(msg.as_ptr(), in_base, msg.len());
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(1);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices).write([
                NativeInlineSlice::new(0x40_0000, 0, msg.len() as u16),
                NativeInlineSlice::default(),
                NativeInlineSlice::default(),
                NativeInlineSlice::default(),
            ]);
        }
        assert!(matches!(
            try_fast_native_pipe_rpc(
                &shared,
                &task,
                &fast,
                slot,
                64,
                &[slave_fd as u64, 0x40_0000, msg.len() as u64, 0, 0, 0],
            ),
            FastNativeRpc::Handled
        ));
        assert_eq!(
            unsafe { std::ptr::addr_of!((*slot.ptr).ret).read() },
            msg.len() as u64
        );

        let p1 = b"foo";
        let p2 = b"-bar\n";
        let mut iov = [0u8; 32];
        iov[0..8].copy_from_slice(&0x41_0000u64.to_le_bytes());
        iov[8..16].copy_from_slice(&(p1.len() as u64).to_le_bytes());
        iov[16..24].copy_from_slice(&0x42_0000u64.to_le_bytes());
        iov[24..32].copy_from_slice(&(p2.len() as u64).to_le_bytes());
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::copy_nonoverlapping(iov.as_ptr(), in_base, 32);
            std::ptr::copy_nonoverlapping(p1.as_ptr(), in_base.add(32), p1.len());
            std::ptr::copy_nonoverlapping(p2.as_ptr(), in_base.add(32 + p1.len()), p2.len());
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(3);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices).write([
                NativeInlineSlice::new(0x40_8000, 0, 32),
                NativeInlineSlice::new(0x41_0000, 32, p1.len() as u16),
                NativeInlineSlice::new(0x42_0000, (32 + p1.len()) as u16, p2.len() as u16),
                NativeInlineSlice::default(),
            ]);
        }
        assert!(matches!(
            try_fast_native_tty_writev_rpc(
                &shared,
                &task,
                &fast,
                slot,
                &[slave_fd as u64, 0x40_8000, 2, 0, 0, 0],
            ),
            FastNativeRpc::Handled
        ));
        assert_eq!(
            unsafe { std::ptr::addr_of!((*slot.ptr).ret).read() },
            (p1.len() + p2.len()) as u64
        );
        {
            let _k = shared.lock();
            let got = master_tty.borrow_mut().take_output(64);
            assert_eq!(&got[..], b"hello-ttyfoo-bar\r\n");
        }

        // 2b. BKL-free ppoll (73): NULL timeout, Finite timeout (probed vs unprobed), and zero timeout.
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&rd_fd.to_le_bytes());
        pfd[4..6].copy_from_slice(&1i16.to_le_bytes()); // POLLIN
        let mut ts = [0u8; 16];
        ts[0..8].copy_from_slice(&5i64.to_le_bytes());
        unsafe {
            let in_base = std::ptr::addr_of_mut!((*slot.ptr).inline_in).cast::<u8>();
            std::ptr::copy_nonoverlapping(pfd.as_ptr(), in_base, 8);
            std::ptr::copy_nonoverlapping(ts.as_ptr(), in_base.add(8), 16);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write(2);
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices).write([
                NativeInlineSlice::new(0x50_0000, 0, 8),
                NativeInlineSlice::new(0x50_1000, 8, 16),
                NativeInlineSlice::default(),
                NativeInlineSlice::default(),
            ]);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(1);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_caps).write([
                NativeInlineSlice::cap_with_flags(0x50_0000, 8, INLINE_OUT_CAP_STATELESS),
                NativeInlineSlice::default(),
                NativeInlineSlice::default(),
                NativeInlineSlice::default(),
            ]);
        }
        // NULL timeout -> Handled, 1 inline_out slice with POLLIN.
        assert!(matches!(
            try_fast_native_ppoll_rpc(&shared, &task, &fast, slot, &[0x50_0000, 1, 0, 0, 8, 0]),
            FastNativeRpc::Handled
        ));
        unsafe {
            assert_eq!(std::ptr::addr_of!((*slot.ptr).ret).read(), 1);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).inline_out_cnt).read(), 1);
            let out_base = std::ptr::addr_of!((*slot.ptr).inline_out).cast::<u8>();
            let rev = i16::from_le_bytes([out_base.add(6).read(), out_base.add(7).read()]);
            assert_eq!(rev, 1);
        }
        // Finite timeout WITHOUT probed timeout out_cap -> Fallback (protects read-only timeout).
        assert!(matches!(
            try_fast_native_ppoll_rpc(
                &shared,
                &task,
                &fast,
                slot,
                &[0x50_0000, 1, 0x50_1000, 0, 8, 0],
            ),
            FastNativeRpc::Fallback
        ));
        // Finite timeout WITH probed timeout out_cap -> Handled with 2 slices (timeout first, fds second).
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(2);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_caps[1]).write(
                NativeInlineSlice::cap_with_flags(0x50_1000, 16, INLINE_OUT_CAP_PROBED),
            );
        }
        assert!(matches!(
            try_fast_native_ppoll_rpc(
                &shared,
                &task,
                &fast,
                slot,
                &[0x50_0000, 1, 0x50_1000, 0, 8, 0],
            ),
            FastNativeRpc::Handled
        ));
        unsafe {
            assert_eq!(std::ptr::addr_of!((*slot.ptr).ret).read(), 1);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).inline_out_cnt).read(), 2);
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).inline_out_slices[0])
                    .read()
                    .va,
                0x50_1000
            );
            assert_eq!(
                std::ptr::addr_of!((*slot.ptr).inline_out_slices[1])
                    .read()
                    .va,
                0x50_0000
            );
        }

        // 2c. BKL-free getpeername (205) -> -ENOTCONN on unconnected inet socket, Fallback on pipe.
        assert!(matches!(
            try_fast_native_net_rpc(
                &shared,
                &task,
                &fast,
                slot,
                205,
                &[sock_fd as u64, 0x60_0000, 0x60_0100, 0, 0, 0],
            ),
            FastNativeRpc::Handled
        ));
        assert_eq!(
            unsafe { std::ptr::addr_of!((*slot.ptr).ret).read() },
            Errno::ENOTCONN.to_syscall_return()
        );
        assert!(matches!(
            try_fast_native_net_rpc(
                &shared,
                &task,
                &fast,
                slot,
                205,
                &[wr_fd as u64, 0x60_0000, 0x60_0100, 0, 0, 0],
            ),
            FastNativeRpc::Fallback
        ));

        // Clean up fast refresh & released_one under BKL.
        {
            let mut k = shared.lock();
            let state = task.state.borrow();
            let closed = state.fds.borrow_mut().close(rd_fd).unwrap();
            crate::unix::released_one(&mut k, closed);
            fast.refresh(&shared, &task, &state);
        }
    }

    #[test]
    fn route_a_vm_write_partial_nonstream_cap_and_fast_fcntl() {
        // 1. vm_write_partial against self: valid slice, partial RW->PROT_NONE page boundary, bad VA.
        let page = host_page_size() as usize;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        assert_eq!(
            unsafe { libc::mprotect(ptr.cast::<u8>().add(page).cast(), page, libc::PROT_NONE) },
            0
        );
        let pid = std::process::id() as i32;
        let payload = vec![0x5au8; page + 128];
        if (ptr as u64) + (page as u64) * 2 <= GUEST_VA_LIMIT {
            assert_eq!(
                vm_write_partial(pid, ptr as u64, &payload[..256]),
                256,
                "valid RW write must copy full length"
            );
            assert_eq!(
                vm_write_partial(pid, (ptr as u64) + (page as u64) - 64, &payload[..128]),
                64,
                "straddling RW->PROT_NONE must return exact readable prefix"
            );
            assert_eq!(
                vm_write_partial(pid, (ptr as u64) + (page as u64), &payload[..64]),
                0,
                "PROT_NONE page must write 0 bytes"
            );
        }
        assert_eq!(vm_write_partial(pid, GUEST_VA_LIMIT, &payload[..16]), 0);
        unsafe { libc::munmap(ptr, page * 2) };

        // 2. SlotRef::nonstream_inline_out_cap honors ST vs MT capability rules and 32 KiB cap.
        let shm = ShmMapping::create().unwrap();
        let slot = shm.slot(0);
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_cap_cnt).write(3);
            std::ptr::addr_of_mut!((*slot.ptr).inline_out_caps).write([
                NativeInlineSlice::cap_with_flags(
                    0x10_0000,
                    NATIVE_INLINE_OUT_MAX as u16,
                    INLINE_OUT_CAP_PROBED,
                ),
                NativeInlineSlice::cap_with_flags(0x20_0000, 4096, INLINE_OUT_CAP_STATELESS),
                NativeInlineSlice::cap_with_flags(0x30_0000, 16384, INLINE_OUT_CAP_MT_NONSTREAM),
                NativeInlineSlice::default(),
            ]);
        }
        assert_eq!(
            slot.nonstream_inline_out_cap(0x10_0000, false),
            NATIVE_INLINE_OUT_MAX
        );
        assert_eq!(slot.nonstream_inline_out_cap(0x10_0000, true), 0);
        assert_eq!(slot.nonstream_inline_out_cap(0x20_0000, true), 4096);
        assert_eq!(slot.nonstream_inline_out_cap(0x30_0000, true), 16384);
        assert_eq!(slot.nonstream_inline_out_cap(0x30_1000, true), 12288);

        // 3. BKL-free fcntl(F_GETFD / F_GETFL) via try_fast_native_fcntl_rpc + epoch invalidation.
        let mut k = crate::kernel::Kernel::new(Tier::Native);
        let (proc_info, _, _) = crate::pseudo::tests::add_task(&mut k, 31, 0, true, b"");
        let task = k.tasks[&proc_info.pid].clone();
        task.native_exec.set(true);
        let shared = Arc::new(Shared::new(k));
        let (mut fast, fd) = {
            let _k = shared.lock();
            let state = task.state.borrow();
            let open = crate::fd::OpenFile::new(
                crate::fd::FileKind::Host(0),
                crate::fd::oflags::O_RDONLY | crate::fd::oflags::O_NONBLOCK,
            );
            let fd = state.fds.borrow_mut().install(open, true, 0..1024).unwrap();
            let fast = crate::syscall::fast::Fast::new(&shared, &task, &state);
            (fast, fd)
        };
        // F_GETFD -> 1 (FD_CLOEXEC), CL0 reply_flags == 0.
        assert!(matches!(
            try_fast_native_fcntl_rpc(&shared, &task, &fast, slot, &[fd as u64, 1, 0, 0, 0, 0]),
            FastNativeRpc::Handled
        ));
        unsafe {
            assert_eq!(std::ptr::addr_of!((*slot.ptr).ret).read(), 1);
            assert_eq!(std::ptr::addr_of!((*slot.ptr).reply_flags).read(), 0);
        }
        // F_GETFL -> O_RDONLY | O_NONBLOCK.
        assert!(matches!(
            try_fast_native_fcntl_rpc(&shared, &task, &fast, slot, &[fd as u64, 3, 0, 0, 0, 0]),
            FastNativeRpc::Handled
        ));
        assert_eq!(
            unsafe { std::ptr::addr_of!((*slot.ptr).ret).read() },
            u64::from(crate::fd::oflags::O_RDONLY | crate::fd::oflags::O_NONBLOCK)
        );
        // Unsupported fcntl cmd (F_DUPFD = 0) falls back to BKL.
        assert!(matches!(
            try_fast_native_fcntl_rpc(&shared, &task, &fast, slot, &[fd as u64, 0, 0, 0, 0, 0]),
            FastNativeRpc::Fallback
        ));
        // Bumping open_fl_epoch invalidates F_GETFL while leaving F_GETFD valid until refresh.
        {
            let k = shared.lock();
            k.open_fl_changed();
        }
        assert!(matches!(
            try_fast_native_fcntl_rpc(&shared, &task, &fast, slot, &[fd as u64, 3, 0, 0, 0, 0]),
            FastNativeRpc::Fallback
        ));
        assert!(matches!(
            try_fast_native_fcntl_rpc(&shared, &task, &fast, slot, &[fd as u64, 1, 0, 0, 0, 0]),
            FastNativeRpc::Handled
        ));
        // Flipping cloexec invalidates both until fast.refresh, then reflects updated value.
        {
            let _k = shared.lock();
            let state = task.state.borrow();
            state.fds.borrow_mut().set_cloexec(fd, false).unwrap();
            assert!(matches!(
                try_fast_native_fcntl_rpc(&shared, &task, &fast, slot, &[fd as u64, 1, 0, 0, 0, 0]),
                FastNativeRpc::Fallback
            ));
            fast.refresh(&shared, &task, &state);
        }
        assert!(matches!(
            try_fast_native_fcntl_rpc(&shared, &task, &fast, slot, &[fd as u64, 1, 0, 0, 0, 0]),
            FastNativeRpc::Handled
        ));
        assert_eq!(unsafe { std::ptr::addr_of!((*slot.ptr).ret).read() }, 0);
    }

    #[test]
    fn zygote_warm_spare_gating_and_drop_protocol() {
        let _guard = lock_unpoison(&ACTIVE_PROCS_TEST_LOCK);

        // 1. Toggle env resolution: default true, host override, guest env overrides host.
        assert!(zygote_spare_enabled_with_host(&[], None));
        assert!(!zygote_spare_enabled_with_host(&[], Some(b"0")));
        assert!(!zygote_spare_enabled_with_host(&[], Some(b"false")));
        assert!(!zygote_spare_enabled_with_host(&[], Some(b"off")));
        assert!(zygote_spare_enabled_with_host(&[], Some(b"1")));
        assert!(zygote_spare_enabled_with_host(&[], Some(b"true")));
        assert!(zygote_spare_enabled_with_host(&[], Some(b"on")));
        assert!(zygote_spare_enabled_with_host(
            &[b"APPINE_NATIVE_ZYGOTE_SPARE=1".to_vec()],
            Some(b"0")
        ));
        assert!(!zygote_spare_enabled_with_host(
            &[b"APPINE_NATIVE_ZYGOTE_SPARE=0".to_vec()],
            Some(b"1")
        ));

        // 2. Strict gating: stock Android phantom restriction ALWAYS disables warm spare;
        //    constrained caps (1..=32) ALWAYS disable warm spare; unconstrained (0 or > 32)
        //    enables warm spare iff toggle is true.
        for &cap in &[0usize, 1, 16, 32, 33, 2048] {
            assert!(
                !allow_zygote_warm_spare_for(true, cap, true),
                "android_restricted=true must disable warm spare for cap={cap}"
            );
        }
        for &cap in &[1usize, 16, 32] {
            assert!(
                !allow_zygote_warm_spare_for(false, cap, true),
                "constrained cap={cap} must disable warm spare"
            );
        }
        for &cap in &[0usize, 33, 2048] {
            assert!(
                allow_zygote_warm_spare_for(false, cap, true),
                "unconstrained cap={cap} must allow warm spare"
            );
            assert!(
                !allow_zygote_warm_spare_for(false, cap, false),
                "toggle=false must disable warm spare for cap={cap}"
            );
        }

        // 3. Direct-handoff wire protocol: ZYGOTE_CMD_FORK_SPARE returns [ctrl_sock, pidfd],
        //    blocking take + non-blocking nowait take + WarmSpare::kill_and_reap_sync.
        let (host_sock, z_sock) = create_ctrl_socketpair().unwrap();
        let zpid = unsafe { libc::fork() };
        assert!(zpid >= 0);
        if zpid == 0 {
            drop(host_sock);
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = libc::SIG_IGN;
                sa.sa_flags = libc::SA_NOCLDWAIT;
                libc::sigaction(libc::SIGCHLD, &sa, std::ptr::null_mut());
            }
            let fd = z_sock.as_raw_fd();
            for _ in 0..2 {
                let mut req = ZygoteReq::default();
                if recv_ctrl_exact(fd, as_wire_bytes_mut(&mut req)).is_err() {
                    unsafe { libc::_exit(10) };
                }
                if req.magic != ZYGOTE_MAGIC || req.cmd != ZYGOTE_CMD_FORK_SPARE {
                    unsafe { libc::_exit(11) };
                }
                let (p_end, c_end) = create_ctrl_socketpair().unwrap();
                let cpid = unsafe { libc::fork() };
                if cpid == 0 {
                    drop(p_end);
                    unsafe {
                        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                        libc::close(fd);
                    }
                    let mut buf = [0u8; 4];
                    let _ = unsafe {
                        libc::recv(c_end.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                    };
                    unsafe { libc::_exit(0) };
                }
                drop(c_end);
                let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, cpid, 0u32) } as RawFd;
                let resp = ZygoteResp {
                    child_pid: cpid,
                    err: 0,
                };
                if pidfd >= 0 {
                    let _ = send_ctrl_fds(fd, as_wire_bytes(&resp), &[p_end.as_raw_fd(), pidfd]);
                    unsafe { libc::close(pidfd) };
                } else {
                    let _ = send_ctrl_fds(fd, as_wire_bytes(&resp), &[p_end.as_raw_fd()]);
                }
                drop(p_end);
            }
            loop {
                unsafe { libc::pause() };
            }
        }
        drop(z_sock);

        let helper = HelperLaunch::Direct {
            exe: CString::new("/usr/libexec/appine/fake-zygote-spare").unwrap(),
        };
        let client = ZygoteClient::from_parts(helper, zpid, host_sock);
        assert!(client.request_spare_async());
        assert!(!client.request_spare_async()); // already pending
        let sp1 = client
            .take_pending_spare_blocking()
            .expect("take spare 1")
            .expect("Some(WarmSpare)");
        assert!(sp1.pid > 0);
        assert!(!sp1.is_exited());
        let sp1_pid = sp1.pid;
        sp1.kill_and_reap_sync();
        assert_ne!(
            unsafe { libc::kill(sp1_pid, 0) },
            0,
            "kill_and_reap_sync must reap spare child before returning"
        );

        // Request second spare and pop it non-blocking once ready.
        assert!(client.request_spare_async());
        let mut sp2 = None;
        for _ in 0..100 {
            match client.try_take_pending_spare_nowait() {
                Ok(Some(sp)) => {
                    sp2 = Some(sp);
                    break;
                }
                Err(Errno::EAGAIN) => std::thread::sleep(std::time::Duration::from_millis(2)),
                other => panic!("unexpected nowait spare result: {}", other.is_err()),
            }
        }
        let sp2 = sp2.expect("nowait spare 2");
        assert!(sp2.pid > 0 && sp2.pid != sp1_pid);
        drop(sp2);

        // 4. BKL-safe non-blocking drop defers cleanly when ZYGOTE_SPAWNER is contended.
        *lock_unpoison(&ZYGOTE_SPAWNER) = None;
        ZYGOTE_SPARE_ACTIVE.store(true, Ordering::Release);
        ZYGOTE_DEFER_DROP_SPARE.store(false, Ordering::Release);
        {
            let _held = lock_unpoison(&ZYGOTE_SPAWNER);
            drop_zygote_spare_nonblocking();
            assert!(
                ZYGOTE_DEFER_DROP_SPARE.load(Ordering::Acquire),
                "contended ZYGOTE_SPAWNER must latch ZYGOTE_DEFER_DROP_SPARE instead of blocking"
            );
        }
        // Reset global state cleanly.
        drop_zygote_spare();
        assert!(!ZYGOTE_SPARE_ACTIVE.load(Ordering::Acquire));
        assert!(!ZYGOTE_DEFER_DROP_SPARE.load(Ordering::Acquire));

        // 5. Wedged client refuses spare requests/drops without killing the Zygote.
        client.wedged.store(true, Ordering::Release);
        assert!(!client.request_spare_async());
        assert_eq!(
            client.take_pending_spare_blocking().err(),
            Some(ZygoteSpawnErr::ForkFailed(Errno::ETIMEDOUT))
        );
        assert_eq!(unsafe { libc::kill(zpid, 0) }, 0);
        drop(client);
    }

    #[test]
    fn phase9_epoll_ctl_fast_rpc_and_large_pie_svc_cap() {
        use crate::fd::{FileKind, OpenFile, RegularFile, oflags};
        use crate::kernel::{Kernel, Shared};
        use crate::process::Tier;
        use crate::syscall::fast::Fast;

        // 1. T15: large PIE scan threshold covers Go toolchains (5–30 MiB) while staying <= PIC cap.
        const {
            assert!(MAX_SVC_SCAN_SEG_BYTES == 32 * 1024 * 1024);
            assert!(MAX_SVC_SCAN_SEG_BYTES <= FAST_SVC_PIC_MAX_SEG_BYTES);
        }
        for nr in [34u64, 35, 48, 53, 54, 56, 78, 79, 88, 291, 437, 439] {
            assert!(is_inline_path_syscall(nr), "nr={nr} should use inline path");
        }
        assert!(is_fast_inline_syscall(21));

        // 2. T17: try_fast_native_epoll_ctl_rpc rejects regular files with -EPERM only when
        //    event readability is proven by inline_in (or op == EPOLL_CTL_DEL), and falls back
        //    for O_PATH, non-eperm fds, bad ops, or missing inline_in.
        let mut k = Kernel::new(Tier::Native);
        let (proc_info, _, _) = crate::pseudo::tests::add_task(&mut k, 37, 0, true, b"");
        let task = k.tasks[&proc_info.pid].clone();
        task.native_exec.set(true);
        let shared = Arc::new(Shared::new(k));
        let (fast, epfd, reg_fd, opath_fd, host_fd) = {
            let _k = shared.lock();
            let st = task.state.borrow();
            let mut fds = st.fds.borrow_mut();
            let host_ep = appine_hal::memfd(c"t17-ep").unwrap();
            let epfd = fds
                .install(
                    OpenFile::new(FileKind::HostOwned(host_ep.into()), oflags::O_RDWR),
                    true,
                    0..1024,
                )
                .unwrap();
            let reg_file = RegularFile::owned(appine_hal::memfd(c"t17-reg").unwrap());
            let of_reg = OpenFile::new(
                FileKind::Regular {
                    ino: 100,
                    file: reg_file,
                    cow: false,
                },
                oflags::O_RDWR,
            );
            let reg_fd = fds.install(of_reg, false, 0..1024).unwrap();

            let opath_file = RegularFile::owned(appine_hal::memfd(c"t17-opath").unwrap());
            let of_opath = OpenFile::new(
                FileKind::Regular {
                    ino: 101,
                    file: opath_file,
                    cow: false,
                },
                oflags::O_PATH,
            );
            let opath_fd = fds.install(of_opath, false, 0..1024).unwrap();

            let host_fd = fds
                .install(
                    OpenFile::new(FileKind::Host(1), oflags::O_RDONLY),
                    false,
                    0..1024,
                )
                .unwrap();
            drop(fds);
            let fast = Fast::new(&shared, &task, &st);
            (fast, epfd, reg_fd, opath_fd, host_fd)
        };

        let shm = ShmMapping::create().unwrap();
        let slot = shm.slot(0);
        let ev_va = 0x20_0000u64;

        // Missing inline_in on EPOLL_CTL_ADD must fall back so host preserves EFAULT precedence.
        assert!(matches!(
            try_fast_native_epoll_ctl_rpc(
                &shared,
                &task,
                &fast,
                slot,
                &[epfd as u64, 1, reg_fd as u64, ev_va, 0, 0]
            ),
            FastNativeRpc::Fallback
        ));

        // Stage 16 B epoll_event in inline_in -> fast -EPERM on regular file.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_slices[0])
                .write_volatile(NativeInlineSlice::new(ev_va, 0, 16));
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write_volatile(1);
        }
        assert!(matches!(
            try_fast_native_epoll_ctl_rpc(
                &shared,
                &task,
                &fast,
                slot,
                &[epfd as u64, 1, reg_fd as u64, ev_va, 0, 0]
            ),
            FastNativeRpc::Handled
        ));
        assert_eq!(
            unsafe { std::ptr::addr_of!((*slot.ptr).ret).read_volatile() },
            Errno::EPERM.to_syscall_return()
        );

        // EPOLL_CTL_DEL does not require event readability and still returns -EPERM on regular fd.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write_volatile(0);
        }
        assert!(matches!(
            try_fast_native_epoll_ctl_rpc(
                &shared,
                &task,
                &fast,
                slot,
                &[epfd as u64, 2, reg_fd as u64, 0, 0, 0]
            ),
            FastNativeRpc::Handled
        ));
        assert_eq!(
            unsafe { std::ptr::addr_of!((*slot.ptr).ret).read_volatile() },
            Errno::EPERM.to_syscall_return()
        );

        // O_PATH, non-eperm host fd, and unknown op (99) must fall back to BKL.
        unsafe {
            std::ptr::addr_of_mut!((*slot.ptr).inline_in_cnt).write_volatile(1);
        }
        for (op, target) in [(1u64, opath_fd), (1, host_fd), (99, reg_fd)] {
            assert!(matches!(
                try_fast_native_epoll_ctl_rpc(
                    &shared,
                    &task,
                    &fast,
                    slot,
                    &[epfd as u64, op, target as u64, ev_va, 0, 0]
                ),
                FastNativeRpc::Fallback
            ));
        }
    }
}
