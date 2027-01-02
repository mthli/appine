/*
 * Appine Native Execution Backend — Freestanding Bionic-free static-PIE ARM64 guest helper.
 *
 * Runs unmodified ARM64 Linux binaries natively inside [64 KiB, 256 GiB) under Android 17
 * untrusted_app (targetSdk=37) using:
 *   - 6-instruction arch+IP-filtered stacked seccomp-bpf (SECCOMP_RET_TRAP for pc < 0x40_0000_0000)
 *   - 256 KiB aligned per-thread sigaltstack (ThreadCtx at sp & ~0x3ffff; zero TPIDR_EL0/X18 conflict)
 *   - Helper-local fast syscalls (cached IDs getpid..gettid, futex, anon mmap/munmap/mprotect/
 *     mremap/madvise/brk, clocks, nanosleep, sched_yield, prctl PR_{SME,SVE}_GET_VL, rseq)
 *   - Adaptive short-spin-then-futex shared-memory RPC to Appine Rust core/kernel
 *   - Real host clone(CLONE_THREAD) for native multi-threading and vfork, and real host fork()
 *     for hardware CoW process creation.
 */

#include "protocol.h"
#include <stddef.h>
#include <stdint.h>

/* ---- AArch64 Linux syscall numbers ---- */
#define SYS_io_getevents    4
#define SYS_getcwd          17
#define SYS_epoll_ctl       21
#define SYS_epoll_pwait     22
#define SYS_dup3            24
#define SYS_fcntl           25
#define SYS_ioctl           29
#define SYS_flock           32
#define SYS_mkdirat         34
#define SYS_unlinkat        35
#define SYS_statfs          43
#define SYS_fstatfs         44
#define SYS_faccessat       48
#define SYS_fchmodat        53
#define SYS_fchownat        54
#define SYS_openat          56
#define SYS_close           57
#define SYS_getdents64      61
#define SYS_read            63
#define SYS_write           64
#define SYS_readv           65
#define SYS_writev          66
#define SYS_pread64         67
#define SYS_pwrite64        68
#define SYS_preadv          69
#define SYS_pwritev         70
#define SYS_pselect6        72
#define SYS_ppoll           73
#define SYS_readlinkat      78
#define SYS_newfstatat      79
#define SYS_fstat           80
#define SYS_utimensat       88
#define SYS_exit            93
#define SYS_exit_group      94
#define SYS_waitid          95
#define SYS_set_tid_address 96
#define SYS_futex           98
#define SYS_nanosleep       101
#define SYS_clock_gettime   113
#define SYS_clock_getres    114
#define SYS_clock_nanosleep 115
#define SYS_sched_yield     124
#define SYS_kill            129
#define SYS_tkill           130
#define SYS_tgkill          131
#define SYS_sigaltstack     132
#define SYS_rt_sigsuspend   133
#define SYS_rt_sigaction    134
#define SYS_rt_sigprocmask  135
#define SYS_rt_sigtimedwait 137
#define SYS_rt_sigqueueinfo 138
#define SYS_rt_sigreturn    139
#define SYS_prctl           167
#define SYS_gettimeofday    169
#define SYS_getpid          172
#define SYS_getppid         173
#define SYS_getuid          174
#define SYS_geteuid         175
#define SYS_getgid          176
#define SYS_getegid         177
#define SYS_gettid          178
#define SYS_mq_timedreceive 183
#define SYS_msgrcv          188
#define SYS_semtimedop      192
#define SYS_semop           193
#define SYS_socketpair      199
#define SYS_accept          202
#define SYS_sendto          206
#define SYS_recvfrom        207
#define SYS_sendmsg         211
#define SYS_recvmsg         212
#define SYS_brk             214
#define SYS_munmap          215
#define SYS_mremap          216
#define SYS_clone           220
#define SYS_mmap            222
#define SYS_mprotect        226
#define SYS_msync           227
#define SYS_mlock           228
#define SYS_munlock         229
#define SYS_mlockall        230
#define SYS_munlockall      231
#define SYS_mincore         232
#define SYS_madvise         233
#define SYS_remap_file_pages  234
#define SYS_rt_tgsigqueueinfo 240
#define SYS_accept4           242
#define SYS_wait4             260
#define SYS_prlimit64         261
#define SYS_seccomp           277
#define SYS_mlock2            284
#define SYS_preadv2           286
#define SYS_pwritev2          287
#define SYS_statx             291
#define SYS_io_pgetevents     292
#define SYS_rseq              293
#define SYS_io_uring_enter    426
#define SYS_clone3            435
#define SYS_close_range       436
#define SYS_openat2           437
#define SYS_faccessat2        439
#define SYS_epoll_pwait2      441
#define SYS_mseal             462

#define WNOHANG                         1ULL
#define EPOLL_CTL_DEL                   2ULL
#define F_SETLKW                        7ULL
#define F_OFD_SETLKW                    38ULL
#define IOCTL_DMABUF_EXPORT_SYNC_FILE   0x6202u
#define IOCTL_DRM_VERSION               0x6400u
#define IOCTL_DRM_GET_CAP               0x640cu
#define IOCTL_DRM_PRIME_HANDLE_TO_FD    0x642du
#define IOCTL_DRM_PRIME_FD_TO_HANDLE    0x642eu
#define IOCTL_VIRTGPU_MAP               0x6441u
#define IOCTL_VIRTGPU_EXECBUFFER        0x6442u
#define IOCTL_VIRTGPU_GETPARAM          0x6443u
#define IOCTL_VIRTGPU_RESOURCE_INFO     0x6445u
#define IOCTL_VIRTGPU_GET_CAPS          0x6449u
#define IOCTL_VIRTGPU_RESOURCE_CREATE   0x644au
#define IOCTL_NS_MNT_GET_NEXT           0xb70bu
#define IOCTL_NS_MNT_GET_PREV           0xb70cu
#define IOCTL_SYNC_IOC_FILE_INFO_CMD    0xc0383e04u

/* ---- Linux ABI constants ---- */
#define THREAD_CTX_HEADER_SIZE   4096ULL
#define ABI_STAT_SIZE            128u
#define ABI_STATX_SIZE           256u
#define ABI_STATFS_SIZE          120u
#define ABI_POLLFD_SIZE          8u
#define ABI_EPOLL_EVENT_SIZE     16u
#define ABI_SIGACTION_SIZE       32u
#define ABI_SIGSET_SIZE          8u
#define ABI_STACK_T_SIZE         24u
#define ABI_TIMESPEC_SIZE        16u
#define ABI_OPEN_HOW_SIZE        24u
#define ABI_SYNC_FILE_INFO_SIZE  56u
#define ABI_SYNC_FENCE_INFO_SIZE 80u

#define AT_FDCWD            (-100)
#define O_RDONLY            0
#define O_CLOEXEC           02000000

#define PROT_NONE           0
#define PROT_READ           1
#define PROT_WRITE          2
#define PROT_EXEC           4

#define MAP_SHARED          0x01
#define MAP_PRIVATE         0x02
#define MAP_FIXED           0x10
#define MAP_ANONYMOUS       0x20
#define MAP_GROWSDOWN       0x0100
#define MAP_LOCKED          0x2000
#define MAP_NORESERVE       0x4000
#define MAP_FIXED_NOREPLACE 0x100000

#define MREMAP_MAYMOVE      1
#define MREMAP_FIXED        2
#define MREMAP_DONTUNMAP    4

#define MS_ASYNC            1ULL
#define MS_INVALIDATE       2ULL
#define MS_SYNC             4ULL
#define MLOCK_ONFAULT       1ULL
#define MADV_DONTNEED       4ULL

#define CLOCK_REALTIME          0
#define CLOCK_MONOTONIC         1
#define CLOCK_MONOTONIC_RAW     4
#define CLOCK_REALTIME_COARSE   5
#define CLOCK_MONOTONIC_COARSE  6
#define CLOCK_BOOTTIME          7
#define CLOCK_TAI               11

#define FUTEX_WAIT          0
#define FUTEX_WAKE          1
#define FUTEX_REQUEUE       3
#define FUTEX_CMP_REQUEUE   4
#define FUTEX_WAKE_OP       5
#define FUTEX_LOCK_PI       6
#define FUTEX_TRYLOCK_PI    8
#define FUTEX_WAIT_BITSET   9
#define FUTEX_WAKE_BITSET   10
#define FUTEX_WAIT_REQUEUE_PI 11
#define FUTEX_CMP_REQUEUE_PI  12
#define FUTEX_LOCK_PI2      13
#define FUTEX_PRIVATE_FLAG  128
#define FUTEX_CLOCK_REALTIME 256
#define FUTEX_CMD_MASK      (~(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME))
#define FUTEX_WAITERS       0x80000000u
#define FUTEX_OWNER_DIED    0x40000000u
#define FUTEX_TID_MASK      0x3fffffffu

#define CLONE_VM            0x00000100ULL
#define CLONE_FS            0x00000200ULL
#define CLONE_FILES         0x00000400ULL
#define CLONE_SIGHAND       0x00000800ULL
#define CLONE_PIDFD         0x00001000ULL
#define CLONE_THREAD        0x00010000ULL
#define CLONE_SETTLS        0x00080000ULL
#define CLONE_CHILD_CLEARTID 0x00200000ULL
#define CLONE_CHILD_SETTID   0x01000000ULL

#define SIGILL              4
#define SIGTRAP             5
#define SIGBUS              7
#define SIGFPE              8
#define SIGKILL             9
#define SIGSEGV             11
#define SIGUSR2             12
#define SIGCHLD             17
#define SIGSTOP             19
#define SIGSYS              31

#define SA_NOCLDWAIT        0x00000002UL
#define SA_SIGINFO          0x00000004UL
#define SA_RESTORER         0x04000000UL
#define SA_ONSTACK          0x08000000UL
#define SA_NODEFER          0x40000000UL

#define SIG_UNBLOCK         1
#define SIG_SETMASK         2

#define PR_SET_PDEATHSIG     1
#define PR_SET_NO_NEW_PRIVS  38
#define PR_SVE_GET_VL        51
#define PR_SME_GET_VL        64
#define PR_SET_VMA           0x53564d41ULL
#define PR_SET_VMA_ANON_NAME 0ULL
#define PR_SET_PTRACER       0x59616d61
#define PR_SET_PTRACER_ANY   ((unsigned long)-1)

#define HWCAP2_SME_BIT      (1ULL << 23)

#define SECCOMP_SET_MODE_FILTER     1
#define SECCOMP_FILTER_FLAG_TSYNC   1
#define SECCOMP_RET_TRAP            0x00030000U
#define SECCOMP_RET_ALLOW           0x7fff0000U
#define AUDIT_ARCH_AARCH64          0xc00000b7U

#define AF_UNIX             1
#define SOCK_SEQPACKET      5
#define SOCK_CLOEXEC        0x80000

#define SOL_SOCKET          1
#define SCM_RIGHTS          1
#define MSG_CTRUNC          0x08u
#define MSG_NOSIGNAL        0x4000u

#define RLIMIT_NOFILE       7

#define AT_NULL             0
#define AT_PAGESZ           6
#define AT_HWCAP            16
#define AT_HWCAP2           26
#define AT_SYSINFO_EHDR     33

#define EPERM               1
#define EINTR               4
#define EIO                 5
#define EBADF               9
#define EAGAIN              11
#define ENOMEM              12
#define EACCES              13
#define EFAULT              14
#define EEXIST              17
#define EINVAL              22
#define EMFILE              24
#define EDEADLK             35
#define ENOSYS              38
#define ETIMEDOUT           110

#define FPSIMD_MAGIC        0x46508001U
#define ESR_MAGIC           0x45535201U

/* ---- Kernel ABI structures (verified via _Static_assert against NDK) ---- */
struct k_sigaction {
    void (*handler)(int, void *, void *);
    unsigned long flags;
    void (*restorer)(void);
    uint64_t mask;
};

struct k_stack_t {
    void *ss_sp;
    int ss_flags;
    int _pad;
    size_t ss_size;
};

struct k_siginfo {
    int32_t si_signo;
    int32_t si_errno;
    int32_t si_code;
    int32_t _pad0;
    uint64_t si_addr; /* fault address or call_addr */
};

struct k_aarch64_ctx {
    uint32_t magic;
    uint32_t size;
};

struct k_fpsimd_ctx {
    struct k_aarch64_ctx head;
    uint32_t fpsr;
    uint32_t fpcr;
    uint64_t vregs[64];
};

struct k_esr_ctx {
    struct k_aarch64_ctx head;
    uint64_t esr;
};

struct k_sigcontext {
    uint64_t fault_address;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint64_t _pad;
    uint8_t  reserved[4096];
};

struct k_ucontext {
    uint64_t uc_flags;
    uint64_t uc_link;
    struct k_stack_t uc_stack;
    uint64_t uc_sigmask[16]; /* 128 bytes (uapi sigset_t + padding) */
    uint64_t _pad_mc;        /* 16-byte align mcontext at offset 176 */
    struct k_sigcontext mcontext;
};

struct k_rt_sigframe {
    uint8_t info[128];
    struct k_ucontext uc;
};

struct k_rlimit64 {
    uint64_t rlim_cur;
    uint64_t rlim_max;
};

struct k_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

struct k_timeval {
    int64_t tv_sec;
    int64_t tv_usec;
};

struct k_timezone {
    int32_t tz_minuteswest;
    int32_t tz_dsttime;
};

_Static_assert(offsetof(struct k_ucontext, uc_stack) == 16, "k_ucontext.uc_stack offset");
_Static_assert(offsetof(struct k_ucontext, uc_sigmask) == 40, "k_ucontext.uc_sigmask offset");
_Static_assert(offsetof(struct k_ucontext, mcontext) == 176, "k_ucontext.mcontext offset");
_Static_assert(sizeof(struct k_ucontext) == 4560, "k_ucontext size");
_Static_assert(sizeof(struct k_sigcontext) == 4384, "k_sigcontext size");
_Static_assert(offsetof(struct k_sigcontext, reserved) == 288, "k_sigcontext.reserved offset");
_Static_assert(sizeof(struct k_fpsimd_ctx) == 528, "k_fpsimd_ctx size");
_Static_assert(sizeof(struct k_rt_sigframe) == 4688, "k_rt_sigframe size");

struct k_iovec {
    void *iov_base;
    size_t iov_len;
};

struct k_msghdr {
    void *msg_name;
    uint32_t msg_namelen;
    uint32_t _pad0;
    struct k_iovec *msg_iov;
    size_t msg_iovlen;
    void *msg_control;
    size_t msg_controllen;
    uint32_t msg_flags;
    uint32_t _pad1;
};

struct k_cmsghdr {
    size_t cmsg_len;
    int32_t cmsg_level;
    int32_t cmsg_type;
};

_Static_assert(sizeof(struct k_cmsghdr) == 16, "k_cmsghdr size");

struct k_sock_filter {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
};

struct k_sock_fprog {
    uint16_t len;
    uint16_t _pad[3];
    struct k_sock_filter *filter;
};

/* Layout shared with native_fast_svc_entry in guest_asm.S (offsets locked via _Static_assert). */
struct GuestStartRegs {
    uint64_t x[31];     /* 0..248 */
    uint64_t sp;        /* 248 */
    uint64_t pc;        /* 256 */
    uint64_t pstate;    /* 264 */
    uint64_t tpidr;     /* 272 */
    uint32_t fpcr;      /* 280 */
    uint32_t fpsr;      /* 284 */
    uint64_t v[64];     /* 288..800 */
};

_Static_assert(sizeof(struct GuestStartRegs) == 800, "GuestStartRegs size");
_Static_assert(offsetof(struct GuestStartRegs, sp) == 248, "GuestStartRegs.sp offset");
_Static_assert(offsetof(struct GuestStartRegs, pc) == 256, "GuestStartRegs.pc offset");
_Static_assert(offsetof(struct GuestStartRegs, pstate) == 264, "GuestStartRegs.pstate offset");
_Static_assert(offsetof(struct GuestStartRegs, tpidr) == 272, "GuestStartRegs.tpidr offset");
_Static_assert(offsetof(struct GuestStartRegs, fpcr) == 280, "GuestStartRegs.fpcr offset");
_Static_assert(offsetof(struct GuestStartRegs, fpsr) == 284, "GuestStartRegs.fpsr offset");
_Static_assert(offsetof(struct GuestStartRegs, v) == 288, "GuestStartRegs.v offset");

/* Matches native_fast_svc_entry frame layout in guest_asm.S (offset 1024 inside ThreadCtx). */
struct FastSvcFrame {
    struct GuestStartRegs regs; /* 0..800 */
    uint64_t stub_ret_lr;       /* 800: stub_i + 16 */
    uint64_t _pad[3];           /* 808..832 */
};

_Static_assert(sizeof(struct FastSvcFrame) == 832, "FastSvcFrame size");
_Static_assert(offsetof(struct FastSvcFrame, stub_ret_lr) == 800, "FastSvcFrame.stub_ret_lr offset");

/* Lives at offset 0 of each thread's 256 KiB aligned sigaltstack.
 * Bytes [0..4096) are OUTSIDE the registered sigaltstack [4096..256 KiB), so fast_frame
 * cannot be overwritten by a host SIGUSR2 signal frame. */
struct ThreadCtx {
    uint32_t slot_idx;          /* 0 */
    uint32_t ready_flag;        /* 4 */
    int32_t  alive_tid;         /* 8 (read by guest_asm.S .Lfind_tctx_mt / .Ltid_scan) */
    int32_t  guest_tid;         /* 12 */
    uint32_t pending_kick;      /* 16 */
    uint32_t _pad0;             /* 20 */
    uint64_t fault_recover_pc;  /* 24 (written by guest_asm.S safe_* guest access helpers) */
    struct GuestStartRegs start_regs; /* 32..832 */
    uint8_t  _pad1[1024 - 832]; /* 832..1024 */
    struct FastSvcFrame fast_frame;   /* 1024..1856 */
};

_Static_assert(offsetof(struct ThreadCtx, alive_tid) == 8, "ThreadCtx.alive_tid offset");
_Static_assert(offsetof(struct ThreadCtx, pending_kick) == 16, "ThreadCtx.pending_kick offset");
_Static_assert(offsetof(struct ThreadCtx, fault_recover_pc) == 24, "ThreadCtx.fault_recover_pc offset");
_Static_assert(offsetof(struct ThreadCtx, fast_frame) == 1024, "ThreadCtx.fast_frame offset");
_Static_assert(sizeof(struct ThreadCtx) <= THREAD_CTX_HEADER_SIZE, "ThreadCtx must fit in 4 KiB header");

/* ---- Extern assembly functions (hidden visibility -> pure PC-relative ADRP+ADD, 0 GOT/relocs) ---- */
extern void _start(void) __attribute__((visibility("hidden")));
extern void host_rt_sigreturn(void) __attribute__((visibility("hidden")));
extern void host_sigreturn_frame(const void *rt_sigframe, uint64_t tpidr)
    __attribute__((noreturn, visibility("hidden")));
extern void save_live_fp_state(struct GuestStartRegs *regs) __attribute__((visibility("hidden")));
extern long safe_copy_from_guest(struct ThreadCtx *tctx, void *dst, const void *src, size_t len)
    __attribute__((visibility("hidden")));
extern long safe_copy_to_guest(struct ThreadCtx *tctx, void *dst, const void *src, size_t len)
    __attribute__((visibility("hidden")));
extern long safe_probe_writable(struct ThreadCtx *tctx, void *addr, size_t len,
                                uint64_t page_mask)
    __attribute__((visibility("hidden")));
extern long safe_store_u32_guest(struct ThreadCtx *tctx, uint32_t *addr, uint32_t val)
    __attribute__((visibility("hidden")));
extern long safe_load_u32_guest(struct ThreadCtx *tctx, const uint32_t *addr, uint32_t *out)
    __attribute__((visibility("hidden")));
extern long safe_cas_u32_guest(struct ThreadCtx *tctx, uint32_t *addr, uint32_t *expected,
                               uint32_t desired)
    __attribute__((visibility("hidden")));
extern long safe_copy_cstr_from_guest(struct ThreadCtx *tctx, uint8_t *dst, uint64_t src_va,
                                      size_t max_len) __attribute__((visibility("hidden")));
extern long interruptible_syscall6(struct ThreadCtx *tctx, long nr,
                                   long a0, long a1, long a2, long a3, long a4, long a5)
    __attribute__((visibility("hidden")));
extern const uint8_t interruptible_sc_start[] __attribute__((visibility("hidden")));
extern const uint8_t interruptible_sc_svc[] __attribute__((visibility("hidden")));
extern const uint8_t interruptible_sc_kicked[] __attribute__((visibility("hidden")));
#define LOCAL_SC_KICKED (-512L)
extern const uint8_t guest_sigret_stub_start[] __attribute__((visibility("hidden")));
extern const uint8_t guest_sigret_stub_end[] __attribute__((visibility("hidden")));
extern const uint8_t guest_vdso_fast_stubs_start[] __attribute__((visibility("hidden")));
extern const uint8_t guest_vdso_fast_stubs_end[] __attribute__((visibility("hidden")));
extern const uint8_t fast_svc_island_dispatch_start[] __attribute__((visibility("hidden")));
extern const uint8_t fast_svc_island_dispatch_end[] __attribute__((visibility("hidden")));
extern const uint8_t fast_svc_stub_template_start[] __attribute__((visibility("hidden")));
extern const uint8_t fast_svc_stub_template_end[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_store_ts[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_store_tv[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_store_tz[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_store_fault[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_mt_probe_sp[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_mt_probe_sp_st[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_mt_probe_fault[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_mt_store_ts[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_mt_store_tv[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_mt_store_tz[] __attribute__((visibility("hidden")));
extern const uint8_t fast_vdso_mt_store_fault[] __attribute__((visibility("hidden")));
extern void native_fast_svc_entry(void) __attribute__((visibility("hidden")));
extern void native_fast_vdso_entry(void) __attribute__((visibility("hidden")));
extern void enter_guest_initial(uint64_t entry, uint64_t guest_sp) __attribute__((noreturn, visibility("hidden")));
extern long host_clone_thread(uint64_t flags, void *child_stack_top,
                              void (*fn)(void *), void *arg, uint32_t *ctid)
    __attribute__((visibility("hidden")));
extern void exit_thread_releasing_slot(uint32_t *slot_state)
    __attribute__((noreturn, visibility("hidden")));

/* C helper called from guest_asm.S and C */
__attribute__((noreturn, visibility("hidden")))
void jump_guest_regs(const struct GuestStartRegs *regs);
static int handle_rpc_loop_regs(struct ThreadCtx *tctx, struct GuestStartRegs *regs,
                                uint32_t op, uint64_t nr,
                                uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5,
                                uint64_t kick_restart, uint64_t unmap_seq_tag,
                                int fp_lazy);

/* ---- Raw syscalls ---- */
static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory");
    return x0;
}

static inline long sc1(long nr, long a0) { return sc6(nr, a0, 0, 0, 0, 0, 0); }
static inline long sc2(long nr, long a0, long a1) { return sc6(nr, a0, a1, 0, 0, 0, 0); }
static inline long sc3(long nr, long a0, long a1, long a2) { return sc6(nr, a0, a1, a2, 0, 0, 0); }
static inline long sc4(long nr, long a0, long a1, long a2, long a3) {
    return sc6(nr, a0, a1, a2, a3, 0, 0);
}

static __attribute__((noreturn)) void host_exit_group(int code) {
    sc1(SYS_exit_group, code);
    for (;;) {}
}

/* ---- Freestanding memcpy / memset ---- */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n >= 8) {
        uint64_t v;
        __builtin_memcpy(&v, s, 8);
        __builtin_memcpy(d, &v, 8);
        d += 8;
        s += 8;
        n -= 8;
    }
    while (n--) *d++ = *s++;
    return dst;
}

void *memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t b = (uint8_t)c;
    while (n--) *d++ = b;
    return dst;
}

static void debug_err(const char *msg) {
    size_t n = 0;
    while (msg[n]) n++;
    sc3(SYS_write, 2, (long)msg, (long)n);
}

static void close_fds_from(uint32_t first_fd) {
    if (sc3(SYS_close_range, (long)first_fd, (long)~0U, 0) != 0) {
        uint32_t limit = 1024u;
        struct k_rlimit64 rl;
        if (sc4(SYS_prlimit64, 0, RLIMIT_NOFILE, 0, (long)&rl) == 0 && rl.rlim_cur > 0) {
            if (rl.rlim_cur > 65536ULL) {
                limit = 65536u;
            } else {
                limit = (uint32_t)rl.rlim_cur;
            }
        }
        if (limit <= first_fd) return;
        for (uint32_t fd = first_fd; fd < limit; fd++) {
            sc1(SYS_close, (long)fd);
        }
    }
}

/* Flush ARM64 D-cache to PoU and invalidate I-cache for [start, start + len). */
static void clear_icache(uint64_t start, uint64_t len) {
    if (len == 0) return;
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xf);
    uint64_t iline = 4ULL << (ctr & 0xf);
    uint64_t end = start + len;
    for (uint64_t p = start & ~(dline - 1ULL); p < end; p += dline) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    for (uint64_t p = start & ~(iline - 1ULL); p < end; p += iline) {
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

/* ---- Lightweight futex mutex ---- */
static void lock_acquire(uint32_t *lk) {
    for (;;) {
        uint32_t expected = 0;
        if (__atomic_compare_exchange_n(lk, &expected, 1, 0,
                                        __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
        for (int spin = 0; spin < 200; spin++) {
            if (__atomic_load_n(lk, __ATOMIC_RELAXED) == 0) break;
            __asm__ volatile("yield" ::: "memory");
        }
        if (__atomic_load_n(lk, __ATOMIC_RELAXED) != 0) {
            sc6(SYS_futex, (long)lk, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);
        }
    }
}

static void lock_release(uint32_t *lk) {
    __atomic_store_n(lk, 0, __ATOMIC_RELEASE);
    sc6(SYS_futex, (long)lk, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);
}

/* ---- Global helper state (zero static pointer initializers -> 0 ELF relocs) ---- */
/* Symbols referenced from guest_asm.S use hidden visibility (pure PC-relative ADRP). */
__attribute__((visibility("hidden"))) struct NativeShm *g_shm;
__attribute__((visibility("hidden"))) struct ThreadCtx *g_altstacks[NATIVE_MAX_SLOTS];
__attribute__((visibility("hidden"))) struct ThreadCtx *g_tid_hint[256];
__attribute__((visibility("hidden"))) uint32_t g_ever_multithreaded;
__attribute__((visibility("hidden"))) uint32_t g_has_sme;
__attribute__((visibility("hidden"))) uint32_t g_has_dit;
__attribute__((visibility("hidden"))) uint64_t g_vdso_clock_gettime;
__attribute__((visibility("hidden"))) uint64_t g_vdso_gettimeofday;
static uint64_t g_spin_active_ticks;
static uint64_t g_spin_mt_ticks;
static uint64_t g_spin_short_ticks;
static uint64_t g_spin_fork_ticks;
static uint32_t g_sigret_mapped;
static uint32_t g_zygote_prewarmed;
static uint32_t g_zygote_vdso_premapped;
static uint64_t g_vdso_orig_base;
static uint64_t g_vdso_orig_len;
static uint32_t g_vdso_clock_offs[3];
static uint64_t g_vdso_ret_pcs[3];
static uint32_t g_vdso_patched;

/* Timeout-budget counter read: omits pipeline-flushing `isb` since spin budgets are approximate. */
static inline uint64_t read_cntvct(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

static inline uint64_t read_cntfrq(void) {
    uint64_t v;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
    return v;
}

static uint64_t spin_ticks_for_us(uint64_t frq, uint64_t us) {
    uint64_t q = frq / 1000000ULL;
    uint64_t r = frq % 1000000ULL;
    uint64_t ticks = q * us + (r * us) / 1000000ULL;
    return (ticks < 16ULL) ? 16ULL : ticks;
}

static uint32_t g_mem_lock;
static uint32_t g_ctrl_lock;
static uint32_t g_fast_svc_enabled;
static uint32_t g_memfd_exec_blocked;
static uint64_t g_map_commit_seq;

static uint64_t g_page_size;
static uint64_t g_page_mask;
static uint64_t g_sigret_va;
static uint64_t g_brk_start;
static uint64_t g_brk_cur;
static uint64_t g_brk_limit;
static uint64_t g_mmap_cursor;
static uint64_t g_large_mmap_cursor;

#define FREE_VA_CAP              256
#define NATIVE_LARGE_CAGE_THRESH (4ULL << 30) /* 4 GiB */
struct FreeVa {
    uint64_t start;
    uint64_t len;
};
static struct FreeVa g_free_va[FREE_VA_CAP];
static uint32_t g_free_va_cnt;

/* Active Fast-SVC trampoline islands (cleaned up automatically when their segment is unmapped).
 * Each slot uses a per-slot seqlock (`seq` odd while mutating, even when stable) so
 * async-signal-safe `pc_in_fast_island` in sigusr2_handler can scan lock-free. */
#define FAST_ISLAND_CAP 128
struct FastIsland {
    uint32_t seq;
    uint32_t _pad;
    uint64_t seg_start;
    uint64_t seg_end;
    uint64_t island_va;
    uint64_t island_len;
};
static struct FastIsland g_islands[FAST_ISLAND_CAP];
static uint32_t g_island_hi;

/* Tracked guest VMAs: kernel-labeled / pinned GPU/audio mappings (whose munmap / MAP_FIXED
 * overwrite / mremap must notify core/kernel), MAP_SHARED ranges (which must never take
 * handle_mprotect's private anonymous copy fallback), read-only MAP_SHARED memfds whose
 * mprotect(PROT_WRITE) must fail with -EACCES (VA_FLAG_NO_WRITE), anonymous-backed file/ELF
 * mappings whose MREMAP_DONTUNMAP must duplicate rather than zero-fill old_addr
 * (VA_FLAG_FILE_ANON), and writable MAP_SHARED overlay/tmpfs hold_ids. */
#define TRACKED_VA_CAP    4096
#define RELEASED_HOLD_CAP TRACKED_VA_CAP
#define VA_FLAG_TRACKED   (1u << 0)
#define VA_FLAG_PINNED    (1u << 1)
#define VA_FLAG_SHARED    (1u << 2)
#define VA_FLAG_NO_WRITE  (1u << 3)
#define VA_FLAG_FILE_ANON  (1u << 4)
#define VA_FLAG_NO_EXEC    (1u << 5)
#define VA_FLAG_DONTEXPAND (1u << 6)
#define VA_FLAG_VDSO       (1u << 7)
struct TrackedVa {
    uint64_t start;
    uint64_t end;
    uint64_t hold_id;
    uint32_t flags;
    uint32_t _pad;
};
static struct TrackedVa g_tracked_vas[TRACKED_VA_CAP];
static uint32_t g_tracked_va_cnt;
static uint32_t g_shared_va_cnt;
static uint32_t g_shared_va_ever;
static uint32_t g_shared_va_overflow;
static uint32_t g_hold_va_overflow;
static uint32_t g_no_write_va_overflow;
static uint32_t g_no_exec_va_overflow;
static uint64_t g_released_holds[RELEASED_HOLD_CAP];
static uint32_t g_released_hold_cnt;

static inline struct ThreadCtx *current_tctx(void) {
    uint64_t sp;
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    return (struct ThreadCtx *)(sp & NATIVE_ALTSTACK_MASK);
}

static inline int in_guest_va(uint64_t addr, uint64_t len) {
    if (addr < NATIVE_GUEST_VA_MIN) return 0;
    if (len == 0) return addr < NATIVE_GUEST_VA_LIMIT;
    if (addr >= NATIVE_GUEST_VA_LIMIT) return 0;
    if (len > NATIVE_GUEST_VA_LIMIT - addr) return 0;
    return 1;
}

static inline uint64_t page_up(uint64_t v) {
    return (v + g_page_size - 1ULL) & g_page_mask;
}

static inline uint64_t page_down(uint64_t v) {
    return v & g_page_mask;
}

static inline int is_page_aligned(uint64_t v) {
    return (v & (g_page_size - 1ULL)) == 0;
}

/* Rounds a positive guest mapping length up to a host page multiple, returning 0 on 0 or overflow
 * at/above NATIVE_GUEST_VA_LIMIT. */
static inline uint64_t page_up_guest_len(uint64_t len) {
    if (len == 0 || len >= NATIVE_GUEST_VA_LIMIT) return 0;
    uint64_t alen = page_up(len);
    return (alen == 0 || alen >= NATIVE_GUEST_VA_LIMIT) ? 0 : alen;
}

static inline int ranges_overlap(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    return a0 < b1 && b0 < a1;
}

/* Async-signal-safe, lock-free check whether `pc` is inside any active Fast-SVC island
 * (including the fixed guest [vdso] clock Fast-SVC stubs inside g_sigret_va). */
static int pc_in_fast_island(uint64_t pc) {
    if (g_sigret_va != 0 &&
        pc >= g_sigret_va + NATIVE_VDSO_STUBS_OFF &&
        pc < g_sigret_va + NATIVE_VDSO_RET_PCS_OFF) {
        return 1;
    }
    uint32_t hi = __atomic_load_n(&g_island_hi, __ATOMIC_ACQUIRE);
    for (uint32_t i = 0; i < hi; i++) {
        for (int attempt = 0; attempt < 4; attempt++) {
            uint32_t s1 = __atomic_load_n(&g_islands[i].seq, __ATOMIC_ACQUIRE);
            if (s1 & 1u) {
                __asm__ volatile("yield" ::: "memory");
                continue;
            }
            uint64_t va = __atomic_load_n(&g_islands[i].island_va, __ATOMIC_RELAXED);
            uint64_t len = __atomic_load_n(&g_islands[i].island_len, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            uint32_t s2 = __atomic_load_n(&g_islands[i].seq, __ATOMIC_RELAXED);
            if (s1 == s2) {
                if (va != 0 && pc >= va && pc < va + len) {
                    return 1;
                }
                break;
            }
        }
    }
    return 0;
}

/* Returns non-zero if [addr, addr + len) overlaps g_sigret_va or any active Fast-SVC island.
 * Caller must hold g_mem_lock. */
static int overlaps_protected_va_locked(uint64_t addr, uint64_t len) {
    if (len == 0) return 0;
    uint64_t end = addr + len;
    if (g_sigret_va != 0 && ranges_overlap(addr, end, g_sigret_va, g_sigret_va + g_page_size)) {
        return 1;
    }
    uint32_t hi = g_island_hi;
    for (uint32_t i = 0; i < hi; i++) {
        uint64_t va = g_islands[i].island_va;
        if (va != 0 && ranges_overlap(addr, end, va, va + g_islands[i].island_len)) {
            return 1;
        }
    }
    return 0;
}

static void tracked_va_append_locked(uint64_t start, uint64_t end,
                                     uint32_t flags, uint64_t hold_id) {
    for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
        if (g_tracked_vas[i].flags == flags && g_tracked_vas[i].hold_id == hold_id) {
            if (g_tracked_vas[i].end == start) {
                g_tracked_vas[i].end = end;
                return;
            }
            if (g_tracked_vas[i].start == end) {
                g_tracked_vas[i].start = start;
                return;
            }
        }
    }
    if (g_tracked_va_cnt < TRACKED_VA_CAP) {
        g_tracked_vas[g_tracked_va_cnt].start = start;
        g_tracked_vas[g_tracked_va_cnt].end = end;
        g_tracked_vas[g_tracked_va_cnt].hold_id = hold_id;
        g_tracked_vas[g_tracked_va_cnt].flags = flags;
        g_tracked_vas[g_tracked_va_cnt]._pad = 0;
        g_tracked_va_cnt++;
        if ((flags & VA_FLAG_SHARED) != 0) {
            __atomic_store_n(&g_shared_va_cnt, g_shared_va_cnt + 1u, __ATOMIC_RELEASE);
        }
    } else {
        if ((flags & (VA_FLAG_SHARED | VA_FLAG_PINNED)) != 0) {
            __atomic_store_n(&g_shared_va_overflow, 1u, __ATOMIC_RELEASE);
        }
        if ((flags & VA_FLAG_NO_WRITE) != 0) {
            g_no_write_va_overflow = 1u;
        }
        if ((flags & VA_FLAG_NO_EXEC) != 0) {
            g_no_exec_va_overflow = 1u;
        }
        if (hold_id != 0) {
            /* Fail-safe: if tracked VA table overflows, never release holds until process exit. */
            g_hold_va_overflow = 1u;
        }
    }
}

static void tracked_va_maybe_release_hold_locked(uint64_t hold_id) {
    if (hold_id == 0 || g_hold_va_overflow) return;
    for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
        if (g_tracked_vas[i].hold_id == hold_id) {
            return;
        }
    }
    uint32_t cnt = __atomic_load_n(&g_released_hold_cnt, __ATOMIC_RELAXED);
    for (uint32_t i = 0; i < cnt; i++) {
        if (g_released_holds[i] == hold_id) {
            return;
        }
    }
    if (cnt < RELEASED_HOLD_CAP) {
        g_released_holds[cnt] = hold_id;
        __atomic_store_n(&g_released_hold_cnt, cnt + 1u, __ATOMIC_RELEASE);
    }
}

static uint64_t pop_released_hold_locked(void) {
    uint32_t cnt = __atomic_load_n(&g_released_hold_cnt, __ATOMIC_RELAXED);
    if (cnt == 0) return 0;
    uint64_t hid = g_released_holds[cnt - 1u];
    __atomic_store_n(&g_released_hold_cnt, cnt - 1u, __ATOMIC_RELEASE);
    return hid;
}

/* Removes, trims, or splits any tracked VA entries overlapping [start, start + len).
 * Returns the bitwise OR of VA_FLAG_* across all overlapped entries, and queues any
 * hold_id whose final tracked range was removed. */
static uint32_t tracked_va_remove_range_locked(uint64_t start, uint64_t len) {
    if (len == 0) return 0;
    uint64_t end = start + len;
    uint32_t hit_flags = 0;
    for (uint32_t i = 0; i < g_tracked_va_cnt; ) {
        uint64_t es = g_tracked_vas[i].start;
        uint64_t ee = g_tracked_vas[i].end;
        if (ee <= start || end <= es) {
            i++;
            continue;
        }
        uint32_t ef = g_tracked_vas[i].flags;
        uint64_t eh = g_tracked_vas[i].hold_id;
        hit_flags |= ef;
        if (start <= es && end >= ee) {
            /* Fully covered: remove entry and release hold_id once no other range references it. */
            g_tracked_vas[i] = g_tracked_vas[g_tracked_va_cnt - 1];
            g_tracked_va_cnt--;
            if ((ef & VA_FLAG_SHARED) != 0 && g_shared_va_cnt > 0) {
                __atomic_store_n(&g_shared_va_cnt, g_shared_va_cnt - 1u, __ATOMIC_RELEASE);
            }
            tracked_va_maybe_release_hold_locked(eh);
            continue;
        }
        if (start <= es && end < ee) {
            /* Left trimmed */
            g_tracked_vas[i].start = end;
        } else if (start > es && end >= ee) {
            /* Right trimmed */
            g_tracked_vas[i].end = start;
        } else {
            /* Strict interior punch-out: split into [es, start) and [end, ee) */
            g_tracked_vas[i].end = start;
            tracked_va_append_locked(end, ee, ef, eh);
        }
        i++;
    }
    return hit_flags;
}

static uint32_t tracked_va_add_locked(uint64_t start, uint64_t len,
                                      uint32_t flags, uint64_t hold_id) {
    if (len == 0 || (flags == 0 && hold_id == 0)) return 0;
    uint32_t hit = tracked_va_remove_range_locked(start, len);
    tracked_va_append_locked(start, start + len, flags, hold_id);
    return hit;
}

static uint64_t tracked_va_hold_id_locked(uint64_t start, uint64_t len) {
    if (len == 0) return 0;
    uint64_t end = start + len;
    for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
        if (ranges_overlap(g_tracked_vas[i].start, g_tracked_vas[i].end, start, end) &&
            g_tracked_vas[i].hold_id != 0) {
            return g_tracked_vas[i].hold_id;
        }
    }
    return 0;
}

static int tracked_va_has_flag_locked(uint64_t start, uint64_t len, uint32_t mask) {
    if (len == 0) return 0;
    uint64_t end = start + len;
    for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
        if (ranges_overlap(g_tracked_vas[i].start, g_tracked_vas[i].end, start, end) &&
            (g_tracked_vas[i].flags & mask) != 0) {
            return 1;
        }
    }
    return 0;
}

static void island_slot_write_locked(struct FastIsland *isl,
                                     uint64_t seg_start, uint64_t seg_end,
                                     uint64_t island_va, uint64_t island_len) {
    uint32_t seq = isl->seq;
    __atomic_store_n(&isl->seq, seq + 1u, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    isl->seg_start = seg_start;
    isl->seg_end = seg_end;
    isl->island_len = island_len;
    isl->island_va = island_va;
    __atomic_store_n(&isl->seq, seq + 2u, __ATOMIC_RELEASE);
}

/* ---- Guest VA allocator (< 256 GiB) ---- */
static void free_va_record_locked(uint64_t addr, uint64_t len) {
    if (len == 0) return;
    uint64_t end = (len > UINT64_MAX - addr) ? UINT64_MAX : addr + len;
    uint64_t lo = addr < NATIVE_MMAP_FLOOR ? NATIVE_MMAP_FLOOR : addr;
    uint64_t hi = end > NATIVE_MMAP_TOP ? NATIVE_MMAP_TOP : end;
    if (hi <= lo) return;

    /* Two-sided coalescing: absorb every adjacent or overlapping entry. */
    for (uint32_t i = 0; i < g_free_va_cnt; ) {
        uint64_t es = g_free_va[i].start;
        uint64_t ee = es + g_free_va[i].len;
        if (ee >= lo && es <= hi) {
            if (es < lo) lo = es;
            if (ee > hi) hi = ee;
            g_free_va[i] = g_free_va[g_free_va_cnt - 1];
            g_free_va_cnt--;
            continue;
        }
        i++;
    }

    uint64_t new_len = hi - lo;
    if (g_free_va_cnt < FREE_VA_CAP) {
        g_free_va[g_free_va_cnt].start = lo;
        g_free_va[g_free_va_cnt].len = new_len;
        g_free_va_cnt++;
        return;
    }

    /* Table full: replace the smallest entry if this freed region is larger. */
    uint32_t min_idx = 0;
    uint64_t min_len = g_free_va[0].len;
    for (uint32_t i = 1; i < g_free_va_cnt; i++) {
        if (g_free_va[i].len < min_len) {
            min_len = g_free_va[i].len;
            min_idx = i;
        }
    }
    if (new_len > min_len) {
        g_free_va[min_idx].start = lo;
        g_free_va[min_idx].len = new_len;
    }
}

/* Remove [addr, addr + len) from g_free_va (splitting entries when carving from the middle). */
static void free_va_consume_locked(uint64_t addr, uint64_t len) {
    if (len == 0 || g_free_va_cnt == 0) return;
    uint64_t end = (len > UINT64_MAX - addr) ? UINT64_MAX : addr + len;
    if (end <= NATIVE_MMAP_FLOOR || addr >= NATIVE_MMAP_TOP) return;
    /* Defer inserting any middle-split tail until after the loop so swap-remove/eviction in
     * free_va_record_locked cannot shift or overwrite entries while iterating. */
    uint64_t split_start = 0;
    uint64_t split_len = 0;
    for (uint32_t i = 0; i < g_free_va_cnt; ) {
        uint64_t es = g_free_va[i].start;
        uint64_t ee = es + g_free_va[i].len;
        if (ee <= addr || es >= end) {
            i++;
            continue;
        }
        if (addr <= es && end >= ee) {
            g_free_va[i] = g_free_va[g_free_va_cnt - 1];
            g_free_va_cnt--;
            continue;
        }
        if (addr <= es) {
            g_free_va[i].start = end;
            g_free_va[i].len = ee - end;
            i++;
        } else if (end >= ee) {
            g_free_va[i].len = addr - es;
            i++;
        } else {
            g_free_va[i].len = addr - es;
            split_start = end;
            split_len = ee - end;
            i++;
        }
    }
    if (split_len > 0) {
        free_va_record_locked(split_start, split_len);
    }
}

static inline int parse_hex_nibble(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

/* Streams host /proc/self/maps line-by-line (zero heap allocation, async-signal-safe, arbitrary
 * line length) and invokes `cb(start, end, prot, is_shared, ctx)` for every VMA until EOF or
 * `cb` returns non-zero. Returns 0 on success or -1 if /proc/self/maps could not be opened. */
static int scan_proc_self_maps(int (*cb)(uint64_t start, uint64_t end, uint32_t prot,
                                         int is_shared, void *ctx),
                               void *ctx) {
    long mfd = sc4(SYS_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY | O_CLOEXEC, 0);
    if (mfd < 0) return -1;

    int state = 0; /* 0=start hex, 1=end hex, 2=perms (rwxp/s), 3=skip to '\n' */
    uint64_t cur_start = 0;
    uint64_t cur_end = 0;
    int perm_idx = 0;
    uint32_t perm_bits = 0;
    int is_shared = 0;
    int stop = 0;
    char buf[4096];

    while (!stop) {
        long n = sc3(SYS_read, mfd, (long)buf, (long)sizeof(buf));
        if (n == -EINTR) continue;
        if (n <= 0) break;
        for (long i = 0; i < n; i++) {
            unsigned char c = (unsigned char)buf[i];
            if (state == 0) {
                int nib = parse_hex_nibble(c);
                if (nib >= 0) {
                    cur_start = (cur_start << 4) | (uint64_t)nib;
                } else if (c == '-') {
                    cur_end = 0;
                    state = 1;
                } else if (c == '\n') {
                    cur_start = 0;
                } else {
                    state = 3;
                }
            } else if (state == 1) {
                int nib = parse_hex_nibble(c);
                if (nib >= 0) {
                    cur_end = (cur_end << 4) | (uint64_t)nib;
                } else if (c == ' ') {
                    perm_idx = 0;
                    perm_bits = 0;
                    is_shared = 0;
                    state = 2;
                } else {
                    state = (c == '\n') ? 0 : 3;
                    if (state == 0) cur_start = 0;
                }
            } else if (state == 2) {
                if (perm_idx == 0 && c == 'r') perm_bits |= PROT_READ;
                else if (perm_idx == 1 && c == 'w') perm_bits |= PROT_WRITE;
                else if (perm_idx == 2 && c == 'x') perm_bits |= PROT_EXEC;
                else if (perm_idx == 3 && c == 's') is_shared = 1;
                perm_idx++;
                if (perm_idx >= 4 || c == ' ' || c == '\n') {
                    if (cb(cur_start, cur_end, perm_bits, is_shared, ctx) != 0) {
                        stop = 1;
                        break;
                    }
                    state = (c == '\n') ? 0 : 3;
                    if (state == 0) cur_start = 0;
                }
            } else if (c == '\n') {
                cur_start = 0;
                state = 0;
            }
        }
    }
    sc1(SYS_close, mfd);
    return 0;
}

struct MlockRangeCtx {
    uint64_t cur;
    uint64_t end;
    int require_accessible;
    int ok;
};

static int mlock_range_check_cb(uint64_t start, uint64_t end, uint32_t prot, int is_shared,
                                void *arg) {
    (void)is_shared;
    struct MlockRangeCtx *ctx = (struct MlockRangeCtx *)arg;
    if (end <= ctx->cur) return 0;
    if (start > ctx->cur) {
        ctx->ok = 0;
        return 1;
    }
    if (ctx->require_accessible && prot == 0) {
        ctx->ok = 0;
        return 1;
    }
    ctx->cur = (end < ctx->end) ? end : ctx->end;
    return ctx->cur >= ctx->end ? 1 : 0;
}

static uint64_t preferred_mmap_align(uint64_t aligned_len) {
    if (aligned_len >= (2ULL << 20)) {
        if ((aligned_len & (aligned_len - 1ULL)) == 0) {
            uint64_t cap = 32ULL << 30;
            return aligned_len <= cap ? aligned_len : cap;
        }
        return 2ULL << 20;
    }
    return g_page_size;
}

struct MapsGapCtx {
    uint64_t aligned_len;
    uint64_t align;
    uint64_t cursor;
    uint64_t best_aligned;
    uint64_t best_unaligned;
};

static void record_maps_gap_candidate(uint64_t gap_lo, uint64_t gap_hi, struct MapsGapCtx *ctx) {
    if (gap_hi <= gap_lo || gap_hi - gap_lo < ctx->aligned_len) return;
    if (ctx->align > g_page_size) {
        uint64_t cand = (gap_hi - ctx->aligned_len) & ~(ctx->align - 1ULL);
        if (cand >= gap_lo && cand > ctx->best_aligned &&
            !overlaps_protected_va_locked(cand, ctx->aligned_len)) {
            ctx->best_aligned = cand;
        }
    }
    uint64_t cand = (gap_hi - ctx->aligned_len) & g_page_mask;
    if (cand >= gap_lo && cand > ctx->best_unaligned &&
        !overlaps_protected_va_locked(cand, ctx->aligned_len)) {
        ctx->best_unaligned = cand;
    }
}

static int maps_gap_scan_cb(uint64_t start, uint64_t end, uint32_t prot, int is_shared,
                            void *arg) {
    (void)prot;
    (void)is_shared;
    struct MapsGapCtx *ctx = (struct MapsGapCtx *)arg;
    if (start >= NATIVE_MMAP_TOP) return 1;
    if (end > NATIVE_MMAP_FLOOR) {
        uint64_t gap_hi = start < NATIVE_MMAP_TOP ? start : NATIVE_MMAP_TOP;
        if (gap_hi > ctx->cursor) {
            record_maps_gap_candidate(ctx->cursor, gap_hi, ctx);
        }
        if (end > ctx->cursor) ctx->cursor = end;
        if (ctx->cursor >= NATIVE_MMAP_TOP) return 1;
    }
    return 0;
}

/* Exact free-gap fallback: scans host /proc/self/maps within [NATIVE_MMAP_FLOOR, NATIVE_MMAP_TOP)
 * so large aligned cages (e.g. Chromium V8/PartitionAlloc/Oilpan) never fail with -ENOMEM while a
 * sufficiently large contiguous gap exists. */
static long map_guest_region_via_proc_maps_locked(uint64_t aligned_len, uint64_t align,
                                                  uint32_t prot, uint32_t base_flags,
                                                  int fd, uint64_t off) {
    struct MapsGapCtx ctx = {
        .aligned_len = aligned_len,
        .align = align,
        .cursor = NATIVE_MMAP_FLOOR,
        .best_aligned = 0,
        .best_unaligned = 0,
    };
    if (scan_proc_self_maps(maps_gap_scan_cb, &ctx) != 0) return -ENOMEM;

    if (ctx.cursor < NATIVE_MMAP_TOP) {
        record_maps_gap_candidate(ctx.cursor, NATIVE_MMAP_TOP, &ctx);
    }

    uint64_t tries[2] = { ctx.best_aligned, ctx.best_unaligned };
    for (int t = 0; t < 2; t++) {
        uint64_t cand = tries[t];
        if (cand == 0) continue;
        if (t == 1 && cand == tries[0]) continue;
        long r = sc6(SYS_mmap, (long)cand, (long)aligned_len, (long)prot,
                     (long)base_flags, (long)fd, (long)off);
        if (r == (long)cand) {
            free_va_consume_locked(cand, aligned_len);
            return r;
        }
        if (r != -EEXIST) return r;
    }
    return -ENOMEM;
}

static void islands_cleanup_on_munmap_locked(uint64_t start, uint64_t len) {
    if (len == 0) return;
    uint64_t end = start + len;
    uint32_t hi = g_island_hi;
    for (uint32_t i = 0; i < hi; i++) {
        uint64_t iva = g_islands[i].island_va;
        if (iva == 0) continue;
        if (start <= g_islands[i].seg_start && end >= g_islands[i].seg_end) {
            uint64_t ilen = g_islands[i].island_len;
            island_slot_write_locked(&g_islands[i], 0, 0, 0, 0);
            sc2(SYS_munmap, (long)iva, (long)ilen);
            free_va_record_locked(iva, ilen);
        }
    }
}

/* Returns non-zero when a non-MAP_GROWSDOWN advisory hint overlaps the primary 160 GiB
 * large-cage zone [NATIVE_MMAP_FLOOR, NATIVE_LARGE_CAGE_TOP). Runtimes like Chromium/V8/
 * PartitionAlloc pass random GetRandomMmapAddr() hints for both small pages and 1-32 GiB cages;
 * honoring them inside [32 GiB, 192 GiB) pins random addresses mid-arena and fragments away
 * contiguous 32-68 GiB gaps needed by PartitionAlloc, V8 Sandbox, and Oilpan CagedHeap.
 * Hints below 32 GiB (e.g. low-4 GiB guard or near-binary code ranges) and >= 192 GiB remain
 * honored; MAP_FIXED / MAP_FIXED_NOREPLACE are handled unconditionally in step 1. */
static inline int should_ignore_advisory_hint(uint64_t h, uint64_t aligned_len, uint32_t flags) {
    return (flags & MAP_GROWSDOWN) == 0 &&
           h < NATIVE_LARGE_CAGE_TOP &&
           h + aligned_len > NATIVE_MMAP_FLOOR;
}

/* Best-fit allocation from g_free_va (natural alignment first, then page alignment).
 * Returns the mapped VA (>= 0), a negative non-EEXIST kernel errno, or 0 if no free entry fits. */
static long alloc_free_va_locked(uint64_t aligned_len, uint64_t align, int preserve_large_holes,
                                 uint32_t prot, uint32_t base_flags, int fd, uint64_t off) {
    for (int pass = 0; pass < (align > g_page_size ? 2 : 1); pass++) {
        uint64_t use_align = (pass == 0) ? align : g_page_size;
        for (;;) {
            uint32_t best_idx = UINT32_MAX;
            uint64_t best_len = UINT64_MAX;
            uint64_t best_va = 0;
            for (uint32_t i = 0; i < g_free_va_cnt; i++) {
                uint64_t es = g_free_va[i].start;
                uint64_t elen = g_free_va[i].len;
                uint64_t ee = es + elen;
                if (elen < aligned_len) continue;
                if (preserve_large_holes && es < NATIVE_LARGE_CAGE_TOP &&
                    elen >= NATIVE_LARGE_CAGE_THRESH) {
                    continue;
                }
                uint64_t va = (ee - aligned_len) & ~(use_align - 1ULL);
                if (va < es) continue;
                if (elen < best_len) {
                    best_len = elen;
                    best_idx = i;
                    best_va = va;
                }
            }
            if (best_idx == UINT32_MAX) break;
            uint64_t es = g_free_va[best_idx].start;
            uint64_t ee = es + g_free_va[best_idx].len;
            long r = sc6(SYS_mmap, (long)best_va, (long)aligned_len, (long)prot,
                         (long)base_flags, (long)fd, (long)off);
            if (r == (long)best_va) {
                uint64_t tail = ee - (best_va + aligned_len);
                if (best_va == es) {
                    if (tail == 0) {
                        g_free_va[best_idx] = g_free_va[g_free_va_cnt - 1];
                        g_free_va_cnt--;
                    } else {
                        g_free_va[best_idx].start = best_va + aligned_len;
                        g_free_va[best_idx].len = tail;
                    }
                } else {
                    g_free_va[best_idx].len = best_va - es;
                    if (tail > 0) free_va_record_locked(best_va + aligned_len, tail);
                }
                return r;
            }
            if (r == -EEXIST) {
                /* Stale free entry: remove and retry best-fit scan */
                g_free_va[best_idx] = g_free_va[g_free_va_cnt - 1];
                g_free_va_cnt--;
                continue;
            }
            return r;
        }
    }
    return 0;
}

/* Maps [va, va + len) strictly below NATIVE_GUEST_VA_LIMIT using MAP_FIXED_NOREPLACE. */
static long map_guest_region_locked(uint64_t hint, uint64_t len, uint32_t prot,
                                    uint32_t flags, int fd, uint64_t off) {
    uint64_t aligned_len = page_up_guest_len(len);
    if (aligned_len == 0) return -ENOMEM;
    if ((flags & MAP_SHARED) != 0) {
        /* Publish before host SYS_mmap so lock-free MT inline_out probing immediately
         * switches to g_mem_lock + VA_FLAG_SHARED verification. */
        __atomic_store_n(&g_shared_va_ever, 1u, __ATOMIC_SEQ_CST);
    }

    uint32_t base_flags = (flags & ~(uint32_t)(MAP_FIXED | MAP_FIXED_NOREPLACE)) | MAP_FIXED_NOREPLACE;

    /* 1. Explicit MAP_FIXED or MAP_FIXED_NOREPLACE */
    if (flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) {
        if (!is_page_aligned(hint)) return -EINVAL;
        if (!in_guest_va(hint, aligned_len)) return -ENOMEM;
        /* Never overwrite the sigreturn stub page or active Fast-SVC islands */
        if (overlaps_protected_va_locked(hint, aligned_len)) {
            return -ENOMEM;
        }
        long r = sc6(SYS_mmap, (long)hint, (long)aligned_len, (long)prot,
                     (long)flags, (long)fd, (long)off);
        if (r == (long)hint) free_va_consume_locked(hint, aligned_len);
        return r;
    }

    /* 2. Respect non-zero advisory hint if inside safe guest window (without forcing
     * MAP_FIXED_NOREPLACE, so Linux enforces MAP_GROWSDOWN guard gaps on unfixed hints). */
    if (hint != 0) {
        uint64_t h = page_down(hint);
        uint64_t hint_limit = NATIVE_STACK_TOP - NATIVE_STACK_SIZE;
        if (h >= NATIVE_GUEST_VA_MIN && h < hint_limit &&
            aligned_len <= hint_limit - h &&
            !should_ignore_advisory_hint(h, aligned_len, flags) &&
            !overlaps_protected_va_locked(h, aligned_len)) {
            long r = sc6(SYS_mmap, (long)h, (long)aligned_len, (long)prot,
                         (long)flags, (long)fd, (long)off);
            if (r >= 0) {
                if (in_guest_va((uint64_t)r, aligned_len) &&
                    !overlaps_protected_va_locked((uint64_t)r, aligned_len)) {
                    free_va_consume_locked((uint64_t)r, aligned_len);
                    return r;
                }
                sc2(SYS_munmap, r, (long)aligned_len);
            }
        }
    }

    uint64_t align = preferred_mmap_align(aligned_len);
    int is_large = (aligned_len >= NATIVE_LARGE_CAGE_THRESH);
    int preserve_large_holes = (!is_large && g_mmap_cursor >= NATIVE_LARGE_CAGE_TOP + aligned_len);

    /* 3. Try reusing a freed VA range */
    long free_r = alloc_free_va_locked(aligned_len, align, preserve_large_holes,
                                       prot, base_flags, fd, off);
    if (free_r != 0) return free_r;

    /* 4. Top-down bump cursor with wrap-around retry.
     * Large cages (>= 4 GiB) pack downward from NATIVE_LARGE_CAGE_TOP (192 GiB) via
     * g_large_mmap_cursor so they never yank g_mmap_cursor out of the 28 GiB top band
     * [192 GiB, 220 GiB) reserved for small/medium mappings. */
    uint64_t *curp = is_large ? &g_large_mmap_cursor : &g_mmap_cursor;
    uint64_t wrap_top = is_large ? NATIVE_LARGE_CAGE_TOP : NATIVE_MMAP_TOP;
    int max_tries = (aligned_len >= (16ULL << 20)) ? 64 : 4096;
    for (int wrap = 0; wrap < 2; wrap++) {
        for (int tries = 0; tries < max_tries; tries++) {
            if (*curp < NATIVE_MMAP_FLOOR + aligned_len) break;
            uint64_t cand = (*curp - aligned_len) & ~(align - 1ULL);
            if (cand < NATIVE_MMAP_FLOOR) break;
            long r = sc6(SYS_mmap, (long)cand, (long)aligned_len, (long)prot,
                         (long)base_flags, (long)fd, (long)off);
            if (r == (long)cand) {
                *curp = cand;
                free_va_consume_locked(cand, aligned_len);
                return r;
            }
            if (r == -EEXIST) {
                uint64_t step = aligned_len > (64ULL << 10) ? aligned_len : (64ULL << 10);
                if (step > (64ULL << 20)) step = 64ULL << 20;
                uint64_t next_cur = cand + aligned_len;
                if (next_cur <= NATIVE_MMAP_FLOOR + step) break;
                *curp = next_cur - step;
                continue;
            }
            return r;
        }
        *curp = wrap_top;
    }

    /* 5. Exact /proc/self/maps free-gap scan fallback */
    return map_guest_region_via_proc_maps_locked(aligned_len, align, prot, base_flags, fd, off);
}

/* ---- Control socket helpers (SCM_RIGHTS) ---- */
static long recv_ctrl(void *buf, size_t len, int *fds_out, int max_fds, int *nfds_out) {
    struct k_iovec iov;
    iov.iov_base = buf;
    iov.iov_len = len;

    _Alignas(size_t) uint8_t cbuf[320];
    _Static_assert(sizeof(cbuf) >= sizeof(struct k_cmsghdr) + BOOT_BATCH_MAX_FDS * sizeof(int),
                   "recv_ctrl cbuf must fit BOOT_BATCH_MAX_FDS");

    struct k_msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    size_t cbuf_used = 0;
    if (fds_out && max_fds > 0) {
        size_t need = sizeof(struct k_cmsghdr) + (size_t)max_fds * sizeof(int);
        cbuf_used = (need + sizeof(size_t) - 1u) & ~(sizeof(size_t) - 1u);
        if (cbuf_used > sizeof(cbuf)) cbuf_used = sizeof(cbuf);
        memset(cbuf, 0, cbuf_used);
        msg.msg_control = cbuf;
        msg.msg_controllen = cbuf_used;
    }

    long r;
    do {
        r = sc3(SYS_recvmsg, NATIVE_FD_CTRL, (long)&msg, 0);
    } while (r == -EINTR);
    if (nfds_out) *nfds_out = 0;
    if (r < 0) return r;

    if (fds_out && max_fds > 0) {
        size_t clen = msg.msg_controllen;
        if (clen > cbuf_used) clen = cbuf_used;
        int truncated = (msg.msg_flags & MSG_CTRUNC) != 0;
        if (clen >= sizeof(struct k_cmsghdr)) {
            struct k_cmsghdr *cm = (struct k_cmsghdr *)cbuf;
            if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS &&
                cm->cmsg_len >= sizeof(struct k_cmsghdr) && cm->cmsg_len <= clen) {
                size_t data_bytes = cm->cmsg_len - sizeof(struct k_cmsghdr);
                int total_fds = (int)(data_bytes / sizeof(int));
                int keep = truncated ? 0 : (total_fds > max_fds ? max_fds : total_fds);
                if (keep > 0) {
                    memcpy(fds_out, cbuf + sizeof(struct k_cmsghdr),
                           (size_t)keep * sizeof(int));
                }
                for (int i = keep; i < total_fds; i++) {
                    int fd = -1;
                    memcpy(&fd, cbuf + sizeof(struct k_cmsghdr) + (size_t)i * sizeof(int),
                           sizeof(int));
                    if (fd >= 0) sc1(SYS_close, fd);
                }
                if (nfds_out) *nfds_out = keep;
            }
        }
        if (truncated) return -EIO;
    }
    return r;
}

static long send_fds_on_sock(int sock, const void *buf, size_t len,
                             const int *fds, int nfds, uint32_t flags) {
    struct k_iovec iov;
    iov.iov_base = (void *)buf;
    iov.iov_len = len;

    _Alignas(size_t) uint8_t cbuf[32];
    _Static_assert(sizeof(cbuf) >= sizeof(struct k_cmsghdr) + 2u * sizeof(int),
                   "send_fds_on_sock cbuf must fit 2 FDs");
    memset(cbuf, 0, sizeof(cbuf));

    struct k_msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (fds && nfds > 0) {
        size_t cmsg_len = sizeof(struct k_cmsghdr) + (size_t)nfds * sizeof(int);
        size_t cmsg_space = (cmsg_len + sizeof(size_t) - 1u) & ~(sizeof(size_t) - 1u);
        if (cmsg_space > sizeof(cbuf)) return -EINVAL;
        msg.msg_control = cbuf;
        msg.msg_controllen = cmsg_space;
        struct k_cmsghdr *cm = (struct k_cmsghdr *)cbuf;
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = cmsg_len;
        memcpy(cbuf + sizeof(struct k_cmsghdr), fds, (size_t)nfds * sizeof(int));
    }
    long r;
    do {
        r = sc3(SYS_sendmsg, sock, (long)&msg, (long)flags);
    } while (r == -EINTR);
    return r;
}

static long send_ctrl_with_fd(const void *buf, size_t len, int fd) {
    return send_fds_on_sock(NATIVE_FD_CTRL, buf, len,
                            (fd >= 0) ? &fd : (const int *)0,
                            (fd >= 0) ? 1 : 0, MSG_NOSIGNAL);
}

static long send_ctrl(const void *buf, size_t len) {
    return send_ctrl_with_fd(buf, len, -1);
}

static long pread_all(int fd, uint8_t *dst, uint64_t len, uint64_t off) {
    uint64_t done = 0;
    while (done < len) {
        long r = sc4(SYS_pread64, fd, (long)(dst + done), (long)(len - done), (long)(off + done));
        if (r == -EINTR) continue;
        if (r < 0) return r;
        if (r == 0) break; /* EOF: remaining bytes already zeroed */
        done += (uint64_t)r;
    }
    return (long)done;
}

/* ---- Phase 2 Safe Load-Time ARM64 ELF .text SVC #0 Rewriter ---- */
struct Elf64_Ehdr_Min {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64_Shdr_Min {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
};

_Static_assert(sizeof(struct Elf64_Ehdr_Min) == 64, "Elf64_Ehdr size");
_Static_assert(sizeof(struct Elf64_Shdr_Min) == 64, "Elf64_Shdr size");

struct FastSvcIslandHdr {
    uint64_t fast_svc_entry;
    uint64_t stub_base;
    uint64_t ret_pc_table;
    uint64_t count;
    uint64_t _pad[4];
};
_Static_assert(sizeof(struct FastSvcIslandHdr) == 64, "FastSvcIslandHdr size");

#define INSN_SVC0           0xd4000001u
#define MAX_PATCH_SITES     2048u

/* Skip `svc #0` when preceded by `mov x8, #imm` (0xd280xxxx) or `mov w8, #imm` (0x5280xxxx)
 * for syscalls that must trap via SIGSYS (sigreturn, clone/clone3, exit/exit_group, munmap). */
static inline int is_skip_fast_svc_prev(uint32_t insn) {
    if ((insn & 0x7fe0001fu) != 0x52800008u) return 0;
    uint32_t nr = (insn >> 5) & 0xffffu;
    return nr == SYS_exit || nr == SYS_exit_group || nr == SYS_rt_sigreturn ||
           nr == SYS_munmap || nr == SYS_clone || nr == SYS_clone3;
}

static inline int in_branch_range(uint64_t pc, uint64_t target) {
    int64_t diff = (int64_t)(target - pc);
    return (diff & 3LL) == 0 && diff >= -(1LL << 27) && diff < (1LL << 27);
}

static inline uint32_t encode_branch(int is_bl, uint64_t pc, uint64_t target) {
    int64_t diff = (int64_t)(target - pc);
    uint32_t imm26 = (uint32_t)((diff >> 2) & 0x03ffffffLL);
    return (is_bl ? 0x94000000u : 0x14000000u) | imm26;
}

static long try_map_near_candidate_locked(uint64_t cand, uint64_t island_len) {
    if (g_brk_limit > g_brk_start &&
        ranges_overlap(cand, cand + island_len, g_brk_start, g_brk_limit)) {
        return -EEXIST;
    }
    if (overlaps_protected_va_locked(cand, island_len)) {
        return -EEXIST;
    }
    return sc6(SYS_mmap, (long)cand, (long)island_len, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
}

/* Allocates an anonymous RW trampoline island strictly within +/-64 MiB of [seg_start, seg_end),
 * avoiding [g_brk_start, g_brk_limit), g_sigret_va, and active islands. */
static long map_near_locked(uint64_t seg_start, uint64_t seg_end, uint64_t island_len) {
    uint64_t step = 64ULL << 10;
    uint64_t up_base = (seg_end + step - 1ULL) & ~(step - 1ULL);
    for (uint32_t i = 0; i < 1024; i++) {
        uint64_t cand = up_base + (uint64_t)i * step;
        if (!in_guest_va(cand, island_len)) break;
        if (cand + island_len - seg_start >= (126ULL << 20)) break;
        long r = try_map_near_candidate_locked(cand, island_len);
        if (r == (long)cand) return r;
    }
    uint64_t dn_base = seg_start & ~(step - 1ULL);
    for (uint32_t i = 0; i < 1024; i++) {
        uint64_t off = (uint64_t)i * step + island_len;
        if (dn_base < NATIVE_GUEST_VA_MIN + off) break;
        uint64_t cand = page_down(dn_base - off);
        if (!in_guest_va(cand, island_len)) break;
        if (seg_end - cand >= (126ULL << 20)) break;
        long r = try_map_near_candidate_locked(cand, island_len);
        if (r == (long)cand) return r;
    }
    return -ENOMEM;
}

static int find_free_island_slot_locked(void) {
    for (uint32_t i = 0; i < FAST_ISLAND_CAP; i++) {
        if (g_islands[i].island_va == 0) {
            return (int)i;
        }
    }
    return -1;
}

static void publish_fast_island_locked(uint64_t seg_map_start, uint64_t seg_map_end,
                                       uint64_t island_va, uint64_t island_len) {
    int slot_i = find_free_island_slot_locked();
    if (slot_i < 0) return;
    island_slot_write_locked(&g_islands[slot_i], seg_map_start, seg_map_end,
                             island_va, island_len);
    if ((uint32_t)slot_i + 1u > g_island_hi) {
        __atomic_store_n(&g_island_hi, (uint32_t)slot_i + 1u, __ATOMIC_RELEASE);
    }
}

static int pic_island_va_for_seg(uint64_t seg_start, uint64_t island_len,
                                 uint64_t *island_va_out) {
    if (island_len == 0 || !is_page_aligned(island_len) || island_len > (1ULL << 20)) {
        return 0;
    }
    int64_t delta = FAST_SVC_PIC_ISLAND_DELTA;
    uint64_t va;
    if (delta < 0) {
        uint64_t abs_d = (uint64_t)(-delta);
        if (seg_start < NATIVE_GUEST_VA_MIN + abs_d) return 0;
        va = seg_start - abs_d;
    } else {
        uint64_t pos_d = (uint64_t)delta;
        if (seg_start > NATIVE_GUEST_VA_LIMIT - pos_d) return 0;
        va = seg_start + pos_d;
    }
    if (!is_page_aligned(va) || !in_guest_va(va, island_len)) return 0;
    *island_va_out = va;
    return 1;
}

static void latch_memfd_exec_blocked(void);

static int pic_island_va_available_locked(uint64_t island_va, uint64_t island_len) {
    if (g_brk_limit > g_brk_start &&
        ranges_overlap(island_va, island_va + island_len, g_brk_start, g_brk_limit)) {
        return 0;
    }
    return !overlaps_protected_va_locked(island_va, island_len);
}

/* Attempts to map `[seg_len .. seg_len + pic_island_len)` from a pre-patched sealed memfd at
 * `seg_start + FAST_SVC_PIC_ISLAND_DELTA` with `MAP_FIXED_NOREPLACE`. Caller holds `g_mem_lock`.
 * Returns 1 on success (writing `island_va_out`), or 0 on collision/unavailability/SELinux denial
 * (latching `g_memfd_exec_blocked` when SELinux denies `PROT_EXEC`). */
static int try_map_pic_island_locked(int fd, uint64_t seg_start, uint64_t seg_len,
                                     uint64_t pic_island_len, uint64_t *island_va_out) {
    uint64_t island_va = 0;
    if (!pic_island_va_for_seg(seg_start, pic_island_len, &island_va) ||
        !pic_island_va_available_locked(island_va, pic_island_len)) {
        return 0;
    }
    long mi = sc6(SYS_mmap, (long)island_va, (long)pic_island_len,
                  PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED_NOREPLACE,
                  fd, (long)seg_len);
    if (mi == (long)island_va) {
        *island_va_out = island_va;
        return 1;
    }
    if (mi == -EACCES || mi == -EPERM) {
        latch_memfd_exec_blocked();
    }
    return 0;
}

/* Reads patched site offsets (relative to seg_start) from a pre-patched sealed memfd's
 * FastSvcPicIslandHdr tail at file offset `seg_len`. Used only on the fallback path when
 * direct PIC mapping cannot proceed (e.g. SELinux memfd PROT_EXEC denial or VA collision). */
static int read_pic_exec_sites_from_memfd(int fd, uint64_t seg_len,
                                          uint32_t *site_offs_out, uint32_t *site_cnt_out) {
    struct FastSvcPicIslandHdr hdr;
    if (pread_all(fd, (uint8_t *)&hdr, sizeof(hdr), seg_len) != (long)sizeof(hdr)) {
        return -EIO;
    }
    if (hdr.magic != FAST_SVC_PIC_ISLAND_MAGIC || hdr.count == 0 ||
        hdr.count > MAX_PATCH_SITES || hdr.seg_len != seg_len ||
        hdr.island_delta != FAST_SVC_PIC_ISLAND_DELTA ||
        hdr.table_off != FAST_SVC_PIC_STUBS_OFF + hdr.count * 32ULL ||
        hdr.island_len < hdr.table_off + hdr.count * 8ULL) {
        return -EIO;
    }
    uint32_t count = (uint32_t)hdr.count;
    uint32_t done = 0;
    int64_t chunk[256];
    while (done < count) {
        uint32_t n = count - done;
        if (n > 256u) n = 256u;
        size_t bytes = (size_t)n * sizeof(int64_t);
        uint64_t off = seg_len + hdr.table_off + (uint64_t)done * sizeof(int64_t);
        if (pread_all(fd, (uint8_t *)chunk, bytes, off) != (long)bytes) {
            return -EIO;
        }
        for (uint32_t i = 0; i < n; i++) {
            int64_t ret_off = chunk[i] + hdr.island_delta;
            if (ret_off < 4 || (uint64_t)ret_off > seg_len) {
                return -EIO;
            }
            uint64_t site_off = (uint64_t)(ret_off - 4);
            if ((site_off & 3ULL) != 0 || site_off + 4ULL > seg_len) {
                return -EIO;
            }
            site_offs_out[done + i] = (uint32_t)site_off;
        }
        done += n;
    }
    *site_cnt_out = count;
    return 0;
}

static void restore_svc0_sites(uint64_t seg_start, const uint32_t *site_offs, uint32_t site_cnt) {
    uint32_t *words = (uint32_t *)(uintptr_t)seg_start;
    for (uint32_t i = 0; i < site_cnt; i++) {
        words[site_offs[i] >> 2] = INSN_SVC0;
    }
}

/* Allocates an anonymous nearby Fast-SVC island and patches `site_offs[0..site_cnt)` inside
 * writable [seg_vaddr, ...). Caller holds `g_mem_lock` and flushes segment icache afterward. */
static void install_fast_svc_island_locked(uint64_t seg_vaddr, uint64_t seg_map_start,
                                           uint64_t seg_map_end, const uint32_t *site_offs,
                                           uint32_t site_cnt) {
    if (!g_fast_svc_enabled || site_cnt == 0 || find_free_island_slot_locked() < 0) return;

    size_t disp_len = (size_t)(fast_svc_island_dispatch_end - fast_svc_island_dispatch_start);
    size_t stub_len = (size_t)(fast_svc_stub_template_end - fast_svc_stub_template_start);
    if (disp_len > 64 || stub_len != 32) return;

    uint64_t stubs_off = 128ULL;
    uint64_t table_off = stubs_off + (uint64_t)site_cnt * 32ULL;
    uint64_t total_len = page_up(table_off + (uint64_t)site_cnt * 8ULL);

    long isl = map_near_locked(seg_map_start, seg_map_end, total_len);
    if (isl < 0) return;

    uint64_t island_va = (uint64_t)isl;
    uint64_t dispatch_va = island_va + 64ULL;
    uint64_t stub_base = island_va + stubs_off;
    uint64_t table_va = island_va + table_off;

    /* Verify every site and stub branch fits inside +/-128 MiB before mutating any guest code */
    for (uint32_t i = 0; i < site_cnt; i++) {
        uint64_t site_va = seg_vaddr + (uint64_t)site_offs[i];
        uint64_t stub_va = stub_base + (uint64_t)i * 32ULL;
        if (!in_branch_range(site_va, stub_va) ||
            !in_branch_range(stub_va + 12ULL, dispatch_va) ||
            !in_branch_range(stub_va + 28ULL, site_va + 4ULL)) {
            sc2(SYS_munmap, (long)island_va, (long)total_len);
            return;
        }
    }

    struct FastSvcIslandHdr *hdr = (struct FastSvcIslandHdr *)(uintptr_t)island_va;
    memset(hdr, 0, sizeof(*hdr));
    hdr->fast_svc_entry = (uint64_t)(uintptr_t)&native_fast_svc_entry;
    hdr->stub_base = stub_base;
    hdr->ret_pc_table = table_va;
    hdr->count = site_cnt;

    memcpy((void *)(uintptr_t)dispatch_va, fast_svc_island_dispatch_start, disp_len);
    uint64_t *ret_table = (uint64_t *)(uintptr_t)table_va;
    uint32_t *guest_words = (uint32_t *)(uintptr_t)seg_vaddr;

    for (uint32_t i = 0; i < site_cnt; i++) {
        uint64_t site_va = seg_vaddr + (uint64_t)site_offs[i];
        uint64_t stub_va = stub_base + (uint64_t)i * 32ULL;
        memcpy((void *)(uintptr_t)stub_va, fast_svc_stub_template_start, 32);
        uint32_t *sw = (uint32_t *)(uintptr_t)stub_va;
        sw[3] = encode_branch(1 /* bl */, stub_va + 12ULL, dispatch_va);
        sw[7] = encode_branch(0 /* b  */, stub_va + 28ULL, site_va + 4ULL);
        ret_table[i] = site_va + 4ULL;
        guest_words[site_offs[i] >> 2] = encode_branch(0 /* b */, site_va, stub_va);
    }

    clear_icache(island_va, total_len);
    sc3(SYS_mprotect, (long)island_va, (long)total_len, PROT_READ | PROT_EXEC);
    publish_fast_island_locked(seg_map_start, seg_map_end, island_va, total_len);
}

/* Safely scans verified ELF64 SHT_PROGBITS|SHF_EXECINSTR sections within [file_off, file_off+filesz)
 * and rewrites eligible `svc #0` instructions into direct branches to a nearby Fast-SVC island.
 * Caller holds `g_mem_lock` and writable memory at [seg_vaddr, seg_vaddr + filesz), and flushes
 * icache afterward. On any parse/range mismatch, leaves code untouched (seccomp-bpf stays armed). */
static void patch_elf_exec_segment_locked(int fd, uint64_t seg_vaddr, uint64_t seg_map_start,
                                          uint64_t seg_map_end, uint64_t file_off,
                                          uint64_t filesz) {
    if (!g_fast_svc_enabled || fd < 0 || filesz < 4) return;
    if ((seg_vaddr & 3ULL) != 0) return;
    if (filesz > UINT64_MAX - file_off) return;

    struct Elf64_Ehdr_Min eh;
    if (pread_all(fd, (uint8_t *)&eh, sizeof(eh), 0) != (long)sizeof(eh)) return;
    if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' ||
        eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F') return;
    if (eh.e_ident[4] != 2 /* ELFCLASS64 */ || eh.e_ident[5] != 1 /* ELFDATA2LSB */) return;
    if (eh.e_machine != 183 /* EM_AARCH64 */) return;
    if (eh.e_shoff == 0 || eh.e_shentsize != sizeof(struct Elf64_Shdr_Min) ||
        eh.e_shnum == 0 || eh.e_shnum > 256) return;

    uint32_t site_offs[MAX_PATCH_SITES];
    uint32_t site_cnt = 0;

    uint64_t seg_file_end = file_off + filesz;
    for (uint16_t i = 0; i < eh.e_shnum && site_cnt < MAX_PATCH_SITES; i++) {
        struct Elf64_Shdr_Min sh;
        uint64_t sh_pos = eh.e_shoff + (uint64_t)i * sizeof(sh);
        if (pread_all(fd, (uint8_t *)&sh, sizeof(sh), sh_pos) != (long)sizeof(sh)) return;
        /* Only scan SHT_PROGBITS (1) with SHF_EXECINSTR (4) */
        if (sh.sh_type != 1u || (sh.sh_flags & 4ULL) == 0 || sh.sh_size < 4) continue;
        if (sh.sh_size > UINT64_MAX - sh.sh_offset) continue;
        uint64_t s_lo = sh.sh_offset > file_off ? sh.sh_offset : file_off;
        uint64_t s_hi = (sh.sh_offset + sh.sh_size) < seg_file_end
                            ? (sh.sh_offset + sh.sh_size)
                            : seg_file_end;
        if (s_lo >= s_hi) continue;
        uint64_t rel_lo = (s_lo - file_off + 3ULL) & ~3ULL;
        uint64_t rel_hi = (s_hi - file_off) & ~3ULL;
        const uint32_t *words = (const uint32_t *)(uintptr_t)seg_vaddr;
        for (uint64_t off = rel_lo; off + 4 <= rel_hi && site_cnt < MAX_PATCH_SITES; off += 4) {
            if (off >= (1ULL << 32)) break;
            uint32_t w = words[off >> 2];
            if (w != INSN_SVC0) continue;
            if (off >= 4 && is_skip_fast_svc_prev(words[(off >> 2) - 1])) {
                continue;
            }
            site_offs[site_cnt++] = (uint32_t)off;
        }
    }
    if (site_cnt == 0) return;

    install_fast_svc_island_locked(seg_vaddr, seg_map_start, seg_map_end, site_offs, site_cnt);
}

static void patch_elf_exec_segment(int fd, uint64_t seg_vaddr, uint64_t seg_map_start,
                                   uint64_t seg_map_end, uint64_t file_off, uint64_t filesz) {
    lock_acquire(&g_mem_lock);
    patch_elf_exec_segment_locked(fd, seg_vaddr, seg_map_start, seg_map_end, file_off, filesz);
    lock_release(&g_mem_lock);
}

static void patch_pic_exec_segment(int fd, uint64_t seg_map_start, uint64_t seg_map_end) {
    uint32_t site_offs[MAX_PATCH_SITES];
    uint32_t site_cnt = 0;
    if (read_pic_exec_sites_from_memfd(fd, seg_map_end - seg_map_start, site_offs, &site_cnt) != 0) {
        return;
    }
    lock_acquire(&g_mem_lock);
    install_fast_svc_island_locked(seg_map_start, seg_map_start, seg_map_end, site_offs, site_cnt);
    lock_release(&g_mem_lock);
}

/* ---- ucontext FPSIMD / ESR helpers ---- */
static void *ucontext_find_ctx(struct k_ucontext *uc, uint32_t magic, size_t min_size) {
    uint8_t *p = uc->mcontext.reserved;
    size_t off = 0;
    while (off + sizeof(struct k_aarch64_ctx) <= sizeof(uc->mcontext.reserved)) {
        struct k_aarch64_ctx *h = (struct k_aarch64_ctx *)(p + off);
        if (h->magic == 0 || h->size == 0) break;
        if (h->magic == magic && h->size >= min_size) {
            return p + off;
        }
        off += h->size;
    }
    return (void *)0;
}

static void ucontext_read_fpsimd(const struct k_ucontext *uc,
                                 uint64_t *v64, uint32_t *fpcr, uint32_t *fpsr) {
    const struct k_fpsimd_ctx *fp = (const struct k_fpsimd_ctx *)ucontext_find_ctx(
        (struct k_ucontext *)uc, FPSIMD_MAGIC, sizeof(struct k_fpsimd_ctx));
    if (fp) {
        *fpsr = fp->fpsr;
        *fpcr = fp->fpcr;
        memcpy(v64, fp->vregs, 64 * sizeof(uint64_t));
        return;
    }
    *fpsr = 0;
    *fpcr = 0;
    memset(v64, 0, 64 * sizeof(uint64_t));
}

static void ucontext_write_fpsimd(struct k_ucontext *uc,
                                  const uint64_t *v64, uint32_t fpcr, uint32_t fpsr) {
    struct k_fpsimd_ctx *fp = (struct k_fpsimd_ctx *)ucontext_find_ctx(
        uc, FPSIMD_MAGIC, sizeof(struct k_fpsimd_ctx));
    if (fp) {
        fp->fpsr = fpsr;
        fp->fpcr = fpcr;
        memcpy(fp->vregs, v64, 64 * sizeof(uint64_t));
    }
}

static uint64_t ucontext_read_esr(const struct k_ucontext *uc) {
    const struct k_esr_ctx *e = (const struct k_esr_ctx *)ucontext_find_ctx(
        (struct k_ucontext *)uc, ESR_MAGIC, sizeof(struct k_esr_ctx));
    return e ? e->esr : 0;
}

static inline void save_core_to_slot(struct NativeSlot *slot, const struct GuestStartRegs *r) {
    slot->sp = r->sp;
    slot->pc = r->pc;
    slot->pstate = r->pstate;
    slot->regs_valid = REGS_VALID_NONE;
}

static void save_gprs_to_slot(struct NativeSlot *slot, const struct GuestStartRegs *r) {
    for (int i = 0; i < 31; i++) slot->x[i] = r->x[i];
    slot->sp = r->sp;
    slot->pc = r->pc;
    slot->pstate = r->pstate;
    slot->regs_valid = REGS_VALID_GPRS;
}

static void save_fp_to_slot(struct NativeSlot *slot, const struct GuestStartRegs *r) {
    slot->tpidr = r->tpidr;
    slot->fpcr = r->fpcr;
    slot->fpsr = r->fpsr;
    memcpy(slot->v, r->v, 64 * sizeof(uint64_t));
    slot->regs_valid = REGS_VALID_FULL;
}

static void save_regs_to_slot(struct NativeSlot *slot, const struct GuestStartRegs *r) {
    save_gprs_to_slot(slot, r);
    save_fp_to_slot(slot, r);
}

static void restore_gprs_from_slot(struct GuestStartRegs *r, const struct NativeSlot *slot) {
    for (int i = 0; i < 31; i++) r->x[i] = slot->x[i];
    r->sp = slot->sp;
    r->pc = slot->pc;
    r->pstate = slot->pstate;
}

static void restore_regs_from_slot(struct GuestStartRegs *r, const struct NativeSlot *slot) {
    restore_gprs_from_slot(r, slot);
    r->tpidr = slot->tpidr;
    r->fpcr = slot->fpcr;
    r->fpsr = slot->fpsr;
    memcpy(r->v, slot->v, 64 * sizeof(uint64_t));
}

static void ucontext_to_regs(const struct k_ucontext *uc, struct GuestStartRegs *r) {
    for (int i = 0; i < 31; i++) r->x[i] = uc->mcontext.regs[i];
    r->sp = uc->mcontext.sp;
    r->pc = uc->mcontext.pc;
    r->pstate = uc->mcontext.pstate;
    uint64_t tp = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    r->tpidr = tp;
    ucontext_read_fpsimd(uc, r->v, &r->fpcr, &r->fpsr);
}

static void regs_to_ucontext(const struct GuestStartRegs *r, struct k_ucontext *uc) {
    for (int i = 0; i < 31; i++) uc->mcontext.regs[i] = r->x[i];
    uc->mcontext.sp = r->sp;
    uc->mcontext.pc = r->pc;
    uc->mcontext.pstate = r->pstate;
    ucontext_write_fpsimd(uc, r->v, r->fpcr, r->fpsr);
}

/* Restores ALL 31 GPRs (including x16 and x17), SP, PC, NZCV, TPIDR_EL0, FPCR/FPSR, and
 * NEON v0..v31 by constructing a valid AArch64 rt_sigframe on the host altstack and invoking
 * host SYS_rt_sigreturn(139). Never touches guest stack memory. */
__attribute__((noreturn, visibility("hidden")))
void jump_guest_regs(const struct GuestStartRegs *regs) {
    _Alignas(16) struct k_rt_sigframe frame;
    /* Zero everything through the fpsimd record + null terminator record. */
    size_t zero_len = offsetof(struct k_rt_sigframe, uc) +
                      offsetof(struct k_ucontext, mcontext) +
                      offsetof(struct k_sigcontext, reserved) +
                      sizeof(struct k_fpsimd_ctx) + 16;
    memset(&frame, 0, zero_len);

    struct ThreadCtx *tctx = current_tctx();
    frame.uc.uc_stack.ss_sp = (void *)((uint8_t *)tctx + THREAD_CTX_HEADER_SIZE);
    frame.uc.uc_stack.ss_flags = 0;
    frame.uc.uc_stack.ss_size = (size_t)(NATIVE_ALTSTACK_SIZE - THREAD_CTX_HEADER_SIZE);

    for (int i = 0; i < 31; i++) {
        frame.uc.mcontext.regs[i] = regs->x[i];
    }
    frame.uc.mcontext.sp = regs->sp;
    frame.uc.mcontext.pc = regs->pc;
    frame.uc.mcontext.pstate = regs->pstate & (0xf0000000ULL | (g_has_dit ? 0x01000000ULL : 0ULL));

    struct k_fpsimd_ctx *fp = (struct k_fpsimd_ctx *)frame.uc.mcontext.reserved;
    fp->head.magic = FPSIMD_MAGIC;
    fp->head.size = sizeof(struct k_fpsimd_ctx);
    fp->fpsr = regs->fpsr;
    fp->fpcr = regs->fpcr;
    memcpy(fp->vregs, regs->v, 64 * sizeof(uint64_t));

    host_sigreturn_frame(&frame, regs->tpidr);
}

/* ---- Allocate 256 KiB aligned per-thread sigaltstack ---- */
static struct ThreadCtx *alloc_altstack_for_slot(uint32_t slot_idx) {
    if (slot_idx >= NATIVE_MAX_SLOTS) return (struct ThreadCtx *)0;
    struct ThreadCtx *existing = __atomic_load_n(&g_altstacks[slot_idx], __ATOMIC_ACQUIRE);
    if (existing) {
        /* If a previous thread used this slot, wait until it has exited kernel-side */
        while (__atomic_load_n(&existing->alive_tid, __ATOMIC_ACQUIRE) != 0) {
            __asm__ volatile("yield" ::: "memory");
        }
        return existing;
    }
    long raw = sc6(SYS_mmap, 0, (long)(2ULL * NATIVE_ALTSTACK_SIZE),
                   PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw < 0) return (struct ThreadCtx *)0;
    uint64_t u = (uint64_t)raw;
    uint64_t aligned = (u + NATIVE_ALTSTACK_SIZE - 1ULL) & NATIVE_ALTSTACK_MASK;
    if (aligned > u) {
        sc2(SYS_munmap, (long)u, (long)(aligned - u));
    }
    uint64_t end = u + 2ULL * NATIVE_ALTSTACK_SIZE;
    if (end > aligned + NATIVE_ALTSTACK_SIZE) {
        sc2(SYS_munmap, (long)(aligned + NATIVE_ALTSTACK_SIZE),
            (long)(end - (aligned + NATIVE_ALTSTACK_SIZE)));
    }
    struct ThreadCtx *ctx = (struct ThreadCtx *)aligned;
    memset(ctx, 0, sizeof(*ctx));
    ctx->slot_idx = slot_idx;
    __atomic_store_n(&g_altstacks[slot_idx], ctx, __ATOMIC_RELEASE);
    return ctx;
}

static void register_altstack(struct ThreadCtx *ctx) {
    struct k_stack_t ss;
    ss.ss_sp = (void *)((uint8_t *)ctx + THREAD_CTX_HEADER_SIZE);
    ss.ss_flags = 0;
    ss._pad = 0;
    ss.ss_size = (size_t)(NATIVE_ALTSTACK_SIZE - THREAD_CTX_HEADER_SIZE);
    sc2(SYS_sigaltstack, (long)&ss, 0);
}

static void register_thread_tid(struct ThreadCtx *ctx, int32_t htid) {
    __atomic_store_n(&ctx->alive_tid, htid, __ATOMIC_RELEASE);
    __atomic_store_n(&g_tid_hint[(uint32_t)htid & 255u], ctx, __ATOMIC_RELEASE);
    /* Tell host kernel to zero ctx->alive_tid when this host thread exits */
    sc1(SYS_set_tid_address, (long)&ctx->alive_tid);
}

/* ---- Child host thread entry (for CLONE_VM: pthread_create and vfork) ---- */
static void clone_child_entry(void *arg) {
    struct ThreadCtx *ctx = (struct ThreadCtx *)arg;
    register_altstack(ctx);

    int32_t htid = (int32_t)sc1(SYS_gettid, 0);
    register_thread_tid(ctx, htid);

    struct NativeSlot *slot = &g_shm->slots[ctx->slot_idx];
    __atomic_store_n(&slot->host_tid, htid, __ATOMIC_RELEASE);

    /* Copy start_regs into ctx->fast_frame.regs (below ctx + 4096, outside sigaltstack)
     * BEFORE unblocking signals and waking parent, so an async SIGUSR2 on sigaltstack
     * cannot overwrite our register snapshot before jump_guest_regs reads it. */
    ctx->fast_frame.regs = ctx->start_regs;

    /* Parent spawned this thread from inside sigsys_handler (where SIGSYS may be masked).
     * Unblock all host signals before entering guest code so SECCOMP_RET_TRAP delivers SIGSYS. */
    uint64_t unblock_all = ~0ULL;
    sc4(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&unblock_all, 0, 8);

    __atomic_store_n(&ctx->ready_flag, 1, __ATOMIC_RELEASE);
    sc6(SYS_futex, (long)&ctx->ready_flag, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, 0, 0, 0);

    if (__atomic_exchange_n(&ctx->pending_kick, 0u, __ATOMIC_ACQ_REL) != 0) {
        handle_rpc_loop_regs(ctx, &ctx->fast_frame.regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0, 0ULL, 0);
    }

    jump_guest_regs(&ctx->fast_frame.regs);
}

/* ---- Adaptive CNTVCT_EL0 time-bounded short-spin-then-futex RPC round-trip ---- */
static void rpc_exchange(struct NativeSlot *slot, uint64_t spin_ticks) {
    /* On AArch64, __ATOMIC_SEQ_CST store (STLR) followed by __ATOMIC_SEQ_CST load (LDAR) already
     * enforces Dekker sequential consistency without an extra `dmb ish` fence. */
    __atomic_store_n(&slot->state, SLOT_REQ_READY, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&slot->host_wait, __ATOMIC_SEQ_CST) != 0) {
        sc6(SYS_futex, (long)&slot->state, FUTEX_WAKE, 1, 0, 0, 0);
    }

    for (;;) {
        if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == SLOT_RESP_READY) {
            return;
        }
        if (spin_ticks > 0) {
            /* Short initial yield burst avoids reading cntvct_el0 on fast RPCs (<500 ns). */
            for (int i = 0; i < 32; i++) {
                if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == SLOT_RESP_READY) {
                    return;
                }
                __asm__ volatile("yield" ::: "memory");
            }
            uint64_t deadline = read_cntvct() + spin_ticks;
            for (;;) {
                for (int i = 0; i < 16; i++) {
                    if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == SLOT_RESP_READY) {
                        return;
                    }
                    __asm__ volatile("yield" ::: "memory");
                }
                if ((int64_t)(read_cntvct() - deadline) >= 0) {
                    break;
                }
            }
        }
        __atomic_store_n(&slot->guest_wait, 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&slot->state, __ATOMIC_SEQ_CST) == SLOT_RESP_READY) {
            __atomic_store_n(&slot->guest_wait, 0, __ATOMIC_RELAXED);
            return;
        }
        sc6(SYS_futex, (long)&slot->state, FUTEX_WAIT, SLOT_REQ_READY, 0, 0, 0);
        __atomic_store_n(&slot->guest_wait, 0, __ATOMIC_RELAXED);
        spin_ticks = g_spin_short_ticks;
    }
}

static int guest_timespec_is_zero(struct ThreadCtx *tctx, uint64_t ts_va) {
    if (ts_va == 0 || !in_guest_va(ts_va, 16)) return 0;
    uint64_t ts[2];
    return safe_copy_from_guest(tctx, ts, (const void *)(uintptr_t)ts_va, sizeof(ts)) == 0 &&
           ts[0] == 0 && ts[1] == 0;
}

static uint64_t spin_ticks_for_rpc(struct ThreadCtx *tctx, uint32_t op, uint64_t nr,
                                   uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    int is_mt = (__atomic_load_n(&g_ever_multithreaded, __ATOMIC_RELAXED) != 0);
    uint64_t active = is_mt ? g_spin_mt_ticks : g_spin_active_ticks;
    if (op == RPC_VFORK_WAIT) {
        return g_spin_short_ticks;
    }
    if (op == RPC_FORK_DONE) {
        return is_mt ? g_spin_mt_ticks : g_spin_fork_ticks;
    }
    if (op != RPC_SYSCALL) {
        return active;
    }
    switch (nr) {
    case SYS_clone:
    case SYS_clone3:
        return is_mt ? g_spin_mt_ticks : g_spin_fork_ticks;
    case SYS_futex: {
        uint32_t cmd = (uint32_t)a1 & (uint32_t)FUTEX_CMD_MASK;
        return (cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET ||
                cmd == FUTEX_LOCK_PI || cmd == FUTEX_LOCK_PI2)
                   ? g_spin_short_ticks
                   : active;
    }
    case SYS_epoll_pwait:
        return ((int32_t)a3 == 0) ? active : g_spin_short_ticks;
    case SYS_epoll_pwait2:
        return guest_timespec_is_zero(tctx, a3) ? active : g_spin_short_ticks;
    case SYS_ppoll:
        return guest_timespec_is_zero(tctx, a2) ? active : g_spin_short_ticks;
    case SYS_pselect6:
        return guest_timespec_is_zero(tctx, a4) ? active : g_spin_short_ticks;
    case SYS_wait4:
        return (a2 & WNOHANG) ? active : g_spin_short_ticks;
    case SYS_waitid:
        return (a3 & WNOHANG) ? active : g_spin_short_ticks;
    case SYS_fcntl:
        return (a1 == F_SETLKW || a1 == F_OFD_SETLKW) ? g_spin_short_ticks : active;
    case SYS_nanosleep:
    case SYS_clock_nanosleep:
    case SYS_flock:
    case SYS_rt_sigsuspend:
    case SYS_rt_sigtimedwait:
    case SYS_accept:
    case SYS_accept4:
    case SYS_io_getevents:
    case SYS_io_pgetevents:
    case SYS_mq_timedreceive:
    case SYS_msgrcv:
    case SYS_semop:
    case SYS_semtimedop:
    case SYS_io_uring_enter:
        return g_spin_short_ticks;
    default:
        return active;
    }
}

/* Signals the host that one runtime control-socket message has been dequeued so a concurrent
 * thread waiting to send another SCM_RIGHTS message can proceed without FD interleaving. */
static void signal_ctrl_rx(void) {
    __atomic_fetch_add(&g_shm->hdr.ctrl_rx_seq, 1u, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&g_shm->hdr.ctrl_rx_wait, __ATOMIC_SEQ_CST) != 0) {
        sc6(SYS_futex, (long)&g_shm->hdr.ctrl_rx_seq, FUTEX_WAKE, 1, 0, 0, 0);
    }
}

/* Publishes deferred piggyback VA metadata and advances the helper-global commit counter while
 * holding `g_mem_lock` so any thread observing a subsequent unmap/remap sees `last_map_seq`
 * via `g_mem_lock` release-acquire transitivity. */
static inline uint64_t publish_deferred_map_locked(struct NativeSlot *slot, uint64_t map_seq,
                                                   long map_res, uint64_t mlen) {
    uint64_t commit_seq = ++g_map_commit_seq;
    if (map_seq != 0) {
        slot->last_map_va = (uint64_t)map_res;
        slot->last_map_len = (map_res >= 0) ? mlen : 0ULL;
        slot->last_map_commit_seq = commit_seq;
        __atomic_store_n(&slot->last_map_seq, map_seq, __ATOMIC_RELEASE);
    }
    return commit_seq;
}

/* Encodes an optional 32-bit tracked-unmap sequence number into a 64-bit slot aux field
 * (bit 32 = valid; 0 = absent). Incremented strictly under `g_mem_lock` so `ACT_FORK_PROC`
 * captures the exact pre-fork vs post-fork boundary for concurrent unmaps. */
#define UNMAP_SEQ_VALID_BIT (1ULL << 32)

static inline uint64_t alloc_unmap_seq_locked(void) {
    uint32_t seq = __atomic_add_fetch(&g_shm->hdr.unmap_tx_seq, 1u, __ATOMIC_SEQ_CST);
    return UNMAP_SEQ_VALID_BIT | (uint64_t)seq;
}

static inline uint64_t maybe_alloc_map_fd_unmap_seq_locked(uint32_t aux_u32, uint64_t map_seq,
                                                           long map_res,
                                                           uint32_t overwritten_tracked) {
    if ((aux_u32 & MAP_FD_FLAG_ACK_VA) == 0 &&
        (overwritten_tracked & VA_FLAG_TRACKED) != 0 &&
        (map_res < 0 || map_seq == 0)) {
        return alloc_unmap_seq_locked();
    }
    return 0ULL;
}

/* Records direct file/memfd mapping cleanup & tracked VA metadata. Caller holds g_mem_lock. */
static void finish_direct_fd_map_locked(long map_res, uint64_t mlen, uint64_t flags,
                                        uint32_t tflags, uint64_t hold_id,
                                        uint32_t *overwritten_tracked_out) {
    if (map_res < 0) return;
    if ((flags & MAP_FIXED) != 0) {
        islands_cleanup_on_munmap_locked((uint64_t)map_res, mlen);
        *overwritten_tracked_out = tracked_va_remove_range_locked((uint64_t)map_res, mlen);
    }
    if (tflags != 0 || hold_id != 0) {
        *overwritten_tracked_out |=
            tracked_va_add_locked((uint64_t)map_res, mlen, tflags, hold_id);
    }
}

/* Maps private PROT_EXEC file/memfd contents into anonymous RW guest memory below 256 GiB,
 * copies bytes via pread_all, optionally patches Fast-SVC sites, flushes icache, applies final
 * prot, and records tracked VA flags. Caller holds g_mem_lock. */
static long map_fd_anon_exec_locked(int recv_fd, uint64_t addr, uint64_t mlen,
                                    uint64_t copy_len, uint64_t copy_off, uint32_t prot,
                                    uint64_t flags, uint32_t tflags, int patch_fast_svc,
                                    uint32_t *overwritten_tracked_out) {
    uint32_t aflags = ((uint32_t)flags & (MAP_FIXED | MAP_FIXED_NOREPLACE | MAP_LOCKED)) |
                      MAP_PRIVATE | MAP_ANONYMOUS;
    long map_res = map_guest_region_locked(addr, mlen, PROT_READ | PROT_WRITE, aflags, -1, 0);
    if (map_res < 0) {
        return map_res;
    }
    if ((flags & MAP_FIXED) != 0) {
        islands_cleanup_on_munmap_locked((uint64_t)map_res, mlen);
        *overwritten_tracked_out = tracked_va_remove_range_locked((uint64_t)map_res, mlen);
    }
    long pr = pread_all(recv_fd, (uint8_t *)map_res, copy_len, copy_off);
    if (pr < 0) {
        sc2(SYS_munmap, map_res, (long)mlen);
        free_va_record_locked((uint64_t)map_res, mlen);
        return pr;
    }
    if (patch_fast_svc) {
        patch_elf_exec_segment_locked(recv_fd, (uint64_t)map_res, (uint64_t)map_res,
                                      (uint64_t)map_res + mlen, copy_off, (uint64_t)pr);
    }
    clear_icache((uint64_t)map_res, mlen);
    long mp = 0;
    if (prot != (PROT_READ | PROT_WRITE)) {
        mp = sc3(SYS_mprotect, map_res, (long)mlen, (long)prot);
    }
    if (mp < 0) {
        sc2(SYS_munmap, map_res, (long)mlen);
        free_va_record_locked((uint64_t)map_res, mlen);
        return mp;
    }
    tflags |= VA_FLAG_FILE_ANON;
    *overwritten_tracked_out |= tracked_va_add_locked((uint64_t)map_res, mlen, tflags, 0);
    return map_res;
}

/* Fallback for MAP_FD_FLAG_PATCHED_EXEC when direct PIC mapping cannot proceed (e.g. Android
 * SELinux memfd PROT_EXEC denial, island VA collision, or g_islands full): copies segment bytes
 * into anonymous RW memory, restores original `svc #0` instructions from the PIC island header,
 * optionally re-patches onto a nearby anonymous island, flushes icache, and applies final prot. */
static long map_fd_anon_unpatch_exec_locked(int recv_fd, uint64_t addr, uint64_t mlen,
                                            uint32_t prot, uint64_t flags, uint32_t tflags,
                                            uint32_t *overwritten_tracked_out) {
    uint32_t site_offs[MAX_PATCH_SITES];
    uint32_t site_cnt = 0;
    if (read_pic_exec_sites_from_memfd(recv_fd, mlen, site_offs, &site_cnt) != 0) {
        return -EIO;
    }
    uint32_t aflags = ((uint32_t)flags & (MAP_FIXED | MAP_FIXED_NOREPLACE | MAP_LOCKED)) |
                      MAP_PRIVATE | MAP_ANONYMOUS;
    long map_res = map_guest_region_locked(addr, mlen, PROT_READ | PROT_WRITE, aflags, -1, 0);
    if (map_res < 0) {
        return map_res;
    }
    if ((flags & MAP_FIXED) != 0) {
        islands_cleanup_on_munmap_locked((uint64_t)map_res, mlen);
        *overwritten_tracked_out = tracked_va_remove_range_locked((uint64_t)map_res, mlen);
    }
    long pr = pread_all(recv_fd, (uint8_t *)map_res, mlen, 0);
    if (pr != (long)mlen) {
        sc2(SYS_munmap, map_res, (long)mlen);
        free_va_record_locked((uint64_t)map_res, mlen);
        return (pr < 0) ? pr : -EIO;
    }
    restore_svc0_sites((uint64_t)map_res, site_offs, site_cnt);
    if (g_fast_svc_enabled) {
        install_fast_svc_island_locked((uint64_t)map_res, (uint64_t)map_res,
                                       (uint64_t)map_res + mlen, site_offs, site_cnt);
    }
    clear_icache((uint64_t)map_res, mlen);
    long mp = 0;
    if (prot != (PROT_READ | PROT_WRITE)) {
        mp = sc3(SYS_mprotect, map_res, (long)mlen, (long)prot);
    }
    if (mp < 0) {
        islands_cleanup_on_munmap_locked((uint64_t)map_res, mlen);
        sc2(SYS_munmap, map_res, (long)mlen);
        free_va_record_locked((uint64_t)map_res, mlen);
        return mp;
    }
    tflags |= VA_FLAG_FILE_ANON;
    *overwritten_tracked_out |= tracked_va_add_locked((uint64_t)map_res, mlen, tflags, 0);
    return map_res;
}

/* Handles `MAP_FD_FLAG_PATCHED_EXEC` inside `handle_act_map_fd`. Caller holds `g_mem_lock`. */
static long handle_act_map_fd_patched_exec_locked(int recv_fd, uint64_t addr, uint64_t mlen,
                                                  uint64_t pic_island_len, uint32_t prot,
                                                  uint64_t flags, uint32_t tflags,
                                                  uint32_t *overwritten_tracked_out) {
    if (__atomic_load_n(&g_memfd_exec_blocked, __ATOMIC_RELAXED) ||
        g_sigret_va != NATIVE_SIGRET_STUB_VA ||
        find_free_island_slot_locked() < 0) {
        return map_fd_anon_unpatch_exec_locked(recv_fd, addr, mlen, prot, flags, tflags,
                                               overwritten_tracked_out);
    }

    uint64_t island_va = 0;
    if ((flags & (MAP_FIXED | MAP_FIXED_NOREPLACE)) != 0) {
        if (is_page_aligned(addr) &&
            try_map_pic_island_locked(recv_fd, addr, mlen, pic_island_len, &island_va)) {
            long map_res = map_guest_region_locked(addr, mlen, prot, (uint32_t)flags, recv_fd, 0);
            if (map_res == (long)addr) {
                free_va_consume_locked(island_va, pic_island_len);
                finish_direct_fd_map_locked(map_res, mlen, flags, tflags, 0,
                                            overwritten_tracked_out);
                publish_fast_island_locked(addr, addr + mlen, island_va, pic_island_len);
                return map_res;
            }
            sc2(SYS_munmap, (long)island_va, (long)pic_island_len);
            int selinux_denied =
                (map_res == -EACCES || (map_res == -EPERM && (flags & MAP_LOCKED) == 0));
            if (!selinux_denied) {
                return map_res;
            }
            latch_memfd_exec_blocked();
        }
        return map_fd_anon_unpatch_exec_locked(recv_fd, addr, mlen, prot, flags, tflags,
                                               overwritten_tracked_out);
    }

    long map_res = map_guest_region_locked(addr, mlen, prot, (uint32_t)flags, recv_fd, 0);
    if (map_res < 0) {
        int selinux_denied =
            (map_res == -EACCES || (map_res == -EPERM && (flags & MAP_LOCKED) == 0));
        if (!selinux_denied) {
            return map_res;
        }
        latch_memfd_exec_blocked();
        return map_fd_anon_unpatch_exec_locked(recv_fd, addr, mlen, prot, flags, tflags,
                                               overwritten_tracked_out);
    }

    uint64_t seg_start = (uint64_t)map_res;
    if (try_map_pic_island_locked(recv_fd, seg_start, mlen, pic_island_len, &island_va)) {
        free_va_consume_locked(island_va, pic_island_len);
        finish_direct_fd_map_locked(map_res, mlen, flags, tflags, 0, overwritten_tracked_out);
        publish_fast_island_locked(seg_start, seg_start + mlen, island_va, pic_island_len);
        return map_res;
    }

    /* Segment is already mapped at seg_start; replace in-place with unpatched anonymous copy +
     * nearby anonymous island fallback. */
    uint64_t rep_flags = (flags & (uint64_t)MAP_LOCKED) | MAP_PRIVATE | MAP_FIXED;
    long rep = map_fd_anon_unpatch_exec_locked(recv_fd, seg_start, mlen, prot, rep_flags, tflags,
                                               overwritten_tracked_out);
    if (rep < 0) {
        sc2(SYS_munmap, (long)seg_start, (long)mlen);
        free_va_record_locked(seg_start, mlen);
    }
    return rep;
}

static void latch_memfd_exec_blocked(void) {
    if (g_shm) {
        __atomic_store_n(&g_shm->hdr.memfd_exec_blocked, 1u, __ATOMIC_RELEASE);
    }
    if (__atomic_exchange_n(&g_memfd_exec_blocked, 1u, __ATOMIC_RELAXED) == 0) {
        debug_err("appine_native_guest: memfd PROT_EXEC denied by SELinux, using anon fallback\n");
    }
}

/* Executes ACT_MAP_FD: receives 1 FD over ctrl_sock, maps it into guest VA (< 256 GiB),
 * optionally uses a sealed exec memfd or runs Fast-SVC patching on private PROT_EXEC file maps,
 * publishes deferred piggyback metadata under g_mem_lock, and closes the FD. */
static long handle_act_map_fd(struct NativeSlot *slot, uint32_t aux_u32, uint64_t addr,
                              uint64_t len, uint64_t offset, uint64_t flags, uint64_t map_seq,
                              uint64_t hold_id, uint64_t *mlen_out, uint64_t *commit_seq_out,
                              uint32_t *overwritten_tracked_out, uint64_t *unmap_seq_tag_out) {
    uint8_t dummy = 0;
    int recv_fd = -1;
    int nfds = 0;
    lock_acquire(&g_ctrl_lock);
    long rr = recv_ctrl(&dummy, 1, &recv_fd, 1, &nfds);
    lock_release(&g_ctrl_lock);
    signal_ctrl_rx();

    long map_res = -EIO;
    uint64_t mlen = page_up_guest_len(len);
    *mlen_out = mlen;
    *commit_seq_out = 0ULL;
    *overwritten_tracked_out = 0;
    *unmap_seq_tag_out = 0ULL;
    if (rr < 0 || nfds != 1 || recv_fd < 0) {
        lock_acquire(&g_mem_lock);
        *commit_seq_out = publish_deferred_map_locked(slot, map_seq, map_res, 0);
        lock_release(&g_mem_lock);
        return map_res;
    }
    if (mlen == 0) {
        sc1(SYS_close, recv_fd);
        lock_acquire(&g_mem_lock);
        *commit_seq_out = publish_deferred_map_locked(slot, map_seq, -ENOMEM, 0);
        lock_release(&g_mem_lock);
        return -ENOMEM;
    }

    uint32_t prot = aux_u32 & 7u;
    int is_exec_memfd = (aux_u32 & MAP_FD_FLAG_EXEC_MEMFD) != 0;
    int is_patched_exec = (aux_u32 & MAP_FD_FLAG_PATCHED_EXEC) != 0;
    uint64_t pic_island_len = is_patched_exec ? slot->aux5 : 0ULL;
    uint32_t tflags = 0;
    if ((aux_u32 & MAP_FD_FLAG_PINNED) != 0) {
        tflags |= VA_FLAG_TRACKED | VA_FLAG_PINNED;
    }
    if ((aux_u32 & MAP_FD_FLAG_ACK_VA) != 0 || map_seq != 0 || hold_id != 0) {
        tflags |= VA_FLAG_TRACKED;
    }
    if ((flags & MAP_SHARED) != 0) {
        tflags |= VA_FLAG_SHARED;
    }
    if ((aux_u32 & MAP_FD_FLAG_NO_WRITE) != 0) {
        tflags |= VA_FLAG_NO_WRITE;
        if ((prot & PROT_WRITE) != 0) {
            sc1(SYS_close, recv_fd);
            lock_acquire(&g_mem_lock);
            *commit_seq_out = publish_deferred_map_locked(slot, map_seq, -EACCES, 0);
            lock_release(&g_mem_lock);
            return -EACCES;
        }
    }
    if ((aux_u32 & MAP_FD_FLAG_NO_EXEC) != 0) {
        tflags |= VA_FLAG_NO_EXEC;
        if ((prot & PROT_EXEC) != 0) {
            sc1(SYS_close, recv_fd);
            lock_acquire(&g_mem_lock);
            *commit_seq_out = publish_deferred_map_locked(slot, map_seq, -EPERM, 0);
            lock_release(&g_mem_lock);
            return -EPERM;
        }
    }

    lock_acquire(&g_mem_lock);
    if (is_exec_memfd && is_patched_exec && (prot & PROT_EXEC) != 0 &&
        (flags & MAP_PRIVATE) != 0) {
        map_res = handle_act_map_fd_patched_exec_locked(recv_fd, addr, mlen, pic_island_len, prot,
                                                        flags, tflags, overwritten_tracked_out);
    } else if (is_exec_memfd && (prot & PROT_EXEC) != 0 && (flags & MAP_PRIVATE) != 0) {
        /* Fast zero-copy path: sealed memfd already holds segment bytes at offset 0.
         * Attempt direct PROT_EXEC mmap; if Android SELinux denies it, fall back cleanly
         * to anonymous pread_all from the memfd and latch g_memfd_exec_blocked. */
        int tried_direct = 0;
        if (!__atomic_load_n(&g_memfd_exec_blocked, __ATOMIC_RELAXED)) {
            tried_direct = 1;
            map_res = map_guest_region_locked(addr, mlen, prot, (uint32_t)flags, recv_fd, 0);
        }
        int selinux_denied =
            tried_direct &&
            (map_res == -EACCES || (map_res == -EPERM && (flags & MAP_LOCKED) == 0));
        if (!tried_direct || selinux_denied) {
            if (selinux_denied) latch_memfd_exec_blocked();
            map_res = map_fd_anon_exec_locked(recv_fd, addr, mlen, mlen, 0, prot, flags, tflags,
                                              0, overwritten_tracked_out);
        } else {
            finish_direct_fd_map_locked(map_res, mlen, flags, tflags, 0, overwritten_tracked_out);
        }
    } else if ((prot & PROT_EXEC) != 0 && (flags & MAP_PRIVATE) != 0) {
        /* When Fast-SVC rewriting is not requested, try direct file-backed PROT_EXEC mmap first
         * so Linux VMA / CoW semantics stay intact on hosts that permit it; fall back to
         * anonymous pread_all when Android SELinux denies PROT_EXEC on app_data_file. */
        int patch_fast_svc = g_fast_svc_enabled && ((aux_u32 & MAP_FD_FLAG_NO_REWRITE) == 0);
        if (!patch_fast_svc) {
            map_res = map_guest_region_locked(addr, mlen, prot, (uint32_t)flags, recv_fd, offset);
            int selinux_denied =
                (map_res == -EACCES || (map_res == -EPERM && (flags & MAP_LOCKED) == 0));
            if (selinux_denied) {
                map_res = map_fd_anon_exec_locked(recv_fd, addr, mlen, len, offset, prot, flags,
                                                  tflags, 0, overwritten_tracked_out);
            } else {
                finish_direct_fd_map_locked(map_res, mlen, flags, tflags, hold_id,
                                            overwritten_tracked_out);
            }
        } else {
            map_res = map_fd_anon_exec_locked(recv_fd, addr, mlen, len, offset, prot, flags,
                                              tflags, 1, overwritten_tracked_out);
        }
    } else {
        map_res = map_guest_region_locked(addr, mlen, prot, (uint32_t)flags, recv_fd, offset);
        finish_direct_fd_map_locked(map_res, mlen, flags, tflags, hold_id,
                                    overwritten_tracked_out);
    }
    *commit_seq_out = publish_deferred_map_locked(slot, map_seq, map_res, mlen);
    *unmap_seq_tag_out = maybe_alloc_map_fd_unmap_seq_locked(aux_u32, map_seq, map_res,
                                                             *overwritten_tracked_out);
    lock_release(&g_mem_lock);
    sc1(SYS_close, recv_fd);
    return map_res;
}

/* Executes ACT_CLONE_THREAD: allocates altstack, spawns host thread, waits for child ready_flag,
 * and aborts child slot on failure. Returns child host tid (> 0) on success or negative errno. */
static long handle_act_clone_thread(const struct GuestStartRegs *regs,
                                    uint32_t cslot, uint64_t child_sp, uint64_t child_tls,
                                    uint64_t clone_flags, int32_t child_vtid,
                                    uint32_t start_traced) {
    struct ThreadCtx *cctx = alloc_altstack_for_slot(cslot);
    long clone_err = 0;
    if (!cctx) {
        clone_err = -ENOMEM;
    } else {
        /* Wait until any prior host thread that used this cached altstack has fully exited the
         * host kernel (CLONE_CHILD_CLEARTID / set_tid_address zeroes alive_tid and calls
         * non-private FUTEX_WAKE only after the thread cannot touch this stack again). */
        int32_t prev_tid;
        while ((prev_tid = __atomic_load_n(&cctx->alive_tid, __ATOMIC_ACQUIRE)) != 0) {
            sc6(SYS_futex, (long)&cctx->alive_tid, FUTEX_WAIT, prev_tid, 0, 0, 0);
        }
        cctx->slot_idx = cslot;
        cctx->ready_flag = 0;
        cctx->guest_tid = child_vtid;
        cctx->pending_kick = start_traced ? 1u : 0u;
        cctx->fault_recover_pc = 0;

        cctx->start_regs = *regs;
        cctx->start_regs.x[0] = 0;
        cctx->start_regs.sp = (child_sp != 0) ? child_sp : regs->sp;
        if (clone_flags & CLONE_SETTLS) {
            cctx->start_regs.tpidr = child_tls;
        }

        /* Monotonic flag: permanently disable single-thread shortcuts once any thread clones. */
        __atomic_store_n(&g_ever_multithreaded, 1u, __ATOMIC_RELEASE);
        void *tramp_top = (void *)((uint8_t *)cctx + NATIVE_ALTSTACK_SIZE);
        uint64_t hflags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                          CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;
        long tid_rc = host_clone_thread(hflags, tramp_top, clone_child_entry, cctx,
                                        (uint32_t *)&cctx->alive_tid);
        if (tid_rc >= 0) {
            /* Wait briefly for child host thread to finish reading start_regs and set host_tid */
            while (__atomic_load_n(&cctx->ready_flag, __ATOMIC_ACQUIRE) == 0) {
                sc6(SYS_futex, (long)&cctx->ready_flag, FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
                    0, 0, 0, 0);
            }
            return tid_rc;
        }
        clone_err = tid_rc;
    }
    /* Wake any Rust child thread waiting on cslot so it exits immediately on clone failure. */
    if (cslot < NATIVE_MAX_SLOTS) {
        struct NativeSlot *child_slot = &g_shm->slots[cslot];
        __atomic_store_n(&child_slot->host_tid, -1, __ATOMIC_RELEASE);
        __atomic_store_n(&child_slot->state, SLOT_REQ_READY, __ATOMIC_SEQ_CST);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        sc6(SYS_futex, (long)&child_slot->state, FUTEX_WAKE, 1, 0, 0, 0);
    }
    return clone_err;
}

/* Moves shm_fd -> NATIVE_FD_SHM (3) and ctrl_fd -> NATIVE_FD_CTRL (4) without clobbering on
 * collision. When `close_extra_fds != 0`, also closes any inherited fds >= 5 (needed after
 * guest fork() in case another thread held transient fds, skipped in single-threaded --zygote
 * children because guest_helper_main already closed fds >= 5 and zygote_loop holds none). */
static void install_helper_fds(int shm_fd, int ctrl_fd, int close_extra_fds, int fail_code) {
    int tmp_ctrl = ctrl_fd;
    if (tmp_ctrl == NATIVE_FD_SHM) {
        int spare = (shm_fd == 10) ? 11 : 10;
        tmp_ctrl = (int)sc3(SYS_dup3, ctrl_fd, spare, 0);
        if (tmp_ctrl < 0) host_exit_group(fail_code);
        sc1(SYS_close, ctrl_fd);
    }
    if (shm_fd != NATIVE_FD_SHM) {
        if (sc3(SYS_dup3, shm_fd, NATIVE_FD_SHM, 0) < 0) {
            host_exit_group(fail_code);
        }
        sc1(SYS_close, shm_fd);
    }
    if (tmp_ctrl != NATIVE_FD_CTRL) {
        if (sc3(SYS_dup3, tmp_ctrl, NATIVE_FD_CTRL, 0) < 0) {
            host_exit_group(fail_code);
        }
        sc1(SYS_close, tmp_ctrl);
    }
    if (close_extra_fds) {
        close_fds_from(5u);
    }
}

static inline void clear_slot_inline_io(struct NativeSlot *slot) {
    slot->inline_flags = 0;
    slot->inline_path_len = 0;
    slot->inline_in_cnt = 0;
    slot->inline_out_cap_cnt = 0;
    slot->inline_out_cnt = 0;
}

/* Reinitializes a freshly forked child helper: swaps fds 3/4 to child SHM/ctrl, unmaps parent SHM
 * and (in multi-threaded parents) foreign thread altstacks, resets single-thread state, and
 * returns child slot 0. When `fast_resume != 0`, host pre-populated `g_shm->hdr.{ids,hdr_flags}`
 * before ACT_FORK_PROC so the child resumes guest execution directly without RPC_FORK_DONE. */
static struct NativeSlot *fork_child_reinit(struct ThreadCtx *tctx,
                                            int child_shm_fd, int child_ctrl_fd,
                                            int fast_resume) {
    g_mem_lock = 0;
    g_ctrl_lock = 0;
    g_shared_va_ever = (g_shared_va_cnt != 0 || g_shared_va_overflow != 0) ? 1u : 0u;
    /* Do NOT die if parent helper exits on execve; NativeProc::drop reaps us cleanly. */
    sc6(SYS_prctl, PR_SET_PDEATHSIG, 0, 0, 0, 0, 0);

    /* Unmap parent's shm, switch fds 3 and 4 to child's shm and ctrl */
    struct NativeShm *old_shm = g_shm;
    g_shm = (struct NativeShm *)0;
    sc2(SYS_munmap, (long)old_shm, (long)page_up(sizeof(struct NativeShm)));

    install_helper_fds(child_shm_fd, child_ctrl_fd, 1, 125);

    long m = sc6(SYS_mmap, 0, (long)page_up(sizeof(struct NativeShm)),
                 PROT_READ | PROT_WRITE, MAP_SHARED, NATIVE_FD_SHM, 0);
    if (m < 0) host_exit_group(125);
    g_shm = (struct NativeShm *)m;

    uint32_t was_mt = __atomic_load_n(&g_ever_multithreaded, __ATOMIC_ACQUIRE);
    int32_t old_tid = tctx->alive_tid;
    if (was_mt != 0u) {
        /* Unmap and clear stale altstacks from other parent threads */
        for (uint32_t i = 0; i < NATIVE_MAX_SLOTS; i++) {
            if (g_altstacks[i] && g_altstacks[i] != tctx) {
                sc2(SYS_munmap, (long)g_altstacks[i], (long)NATIVE_ALTSTACK_SIZE);
                g_altstacks[i] = (struct ThreadCtx *)0;
            }
        }
        if (tctx->slot_idx != 0) {
            g_altstacks[tctx->slot_idx] = (struct ThreadCtx *)0;
        }
        memset(g_tid_hint, 0, sizeof(g_tid_hint));
        __atomic_store_n(&g_ever_multithreaded, 0u, __ATOMIC_RELEASE);
    } else if (old_tid > 0) {
        g_tid_hint[(uint32_t)old_tid & 255u] = (struct ThreadCtx *)0;
    }

    tctx->slot_idx = 0;
    tctx->fault_recover_pc = 0;
    g_altstacks[0] = tctx;

    int32_t ctid = (int32_t)sc1(SYS_gettid, 0);
    tctx->guest_tid = (int32_t)__atomic_load_n(&g_shm->hdr.ids[0], __ATOMIC_ACQUIRE);
    register_thread_tid(tctx, ctid);

    struct NativeSlot *slot = &g_shm->slots[0];
    slot->guest_tid = tctx->guest_tid;
    __atomic_store_n(&slot->host_tid, ctid, __ATOMIC_RELEASE);
    if (!fast_resume) {
        slot->op = RPC_FORK_DONE;
        slot->aux0 = (uint64_t)(uint32_t)ctid;
        slot->aux1 = (uint64_t)(uint32_t)ctid;
        clear_slot_inline_io(slot);
    }
    return slot;
}

/* Copies a short NUL-terminated path (`path_va`, `a1`) into `slot->inline_path` for single-path
 * `*at` syscalls so the host avoids `process_vm_readv` and serves BKL-free cache hits inline. */
static void maybe_fill_inline_path(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                   uint64_t nr, uint64_t path_va) {
    if (nr != SYS_mkdirat && nr != SYS_unlinkat && nr != SYS_faccessat &&
        nr != SYS_fchmodat && nr != SYS_fchownat && nr != SYS_openat &&
        nr != SYS_readlinkat && nr != SYS_newfstatat && nr != SYS_utimensat &&
        nr != SYS_statx && nr != SYS_openat2 && nr != SYS_faccessat2) {
        return;
    }
    if (path_va < NATIVE_GUEST_VA_MIN || path_va >= NATIVE_GUEST_VA_LIMIT) {
        return;
    }
    uint64_t rem = NATIVE_GUEST_VA_LIMIT - path_va;
    size_t avail = (rem < NATIVE_INLINE_PATH_MAX) ? (size_t)rem
                                                  : (size_t)NATIVE_INLINE_PATH_MAX;
    long plen = safe_copy_cstr_from_guest(tctx, slot->inline_path, path_va, avail);
    if (plen >= 0 && plen < (long)NATIVE_INLINE_PATH_MAX) {
        slot->inline_path_len = (uint16_t)plen;
        slot->inline_flags |= INLINE_FLAG_PATH_VALID;
    }
}

/* Copies a small guest input buffer into slot->inline_in under tctx->fault_recover_pc.
 * On fault or overflow, leaves inline_in_cnt unchanged so core/kernel runs the normal path. */
static int push_inline_in(struct ThreadCtx *tctx, struct NativeSlot *slot,
                          size_t *in_used, uint64_t va, size_t len) {
    uint8_t idx = slot->inline_in_cnt;
    if (idx >= NATIVE_INLINE_MAX_SLICES || len == 0 ||
        len > NATIVE_INLINE_IN_MAX - *in_used) {
        return -1;
    }
    if (!in_guest_va(va, len)) return -1;
    size_t off = *in_used;
    if (safe_copy_from_guest(tctx, slot->inline_in + off,
                             (const void *)(uintptr_t)va, len) != 0) {
        return -1;
    }
    slot->inline_in_slices[idx].va = va;
    slot->inline_in_slices[idx].off = (uint16_t)off;
    slot->inline_in_slices[idx].len = (uint16_t)len;
    slot->inline_in_slices[idx].flags = 0;
    slot->inline_in_cnt = (uint8_t)(idx + 1u);
    *in_used = off + len;
    return (int)off;
}

/* Probes writability of [va, va + len) under tctx->fault_recover_pc and registers an output
 * capability slice so core/kernel can stage output inline instead of calling process_vm_writev.
 * Never probes MAP_SHARED ranges (avoids dirtying shared file pages or external SIGBUS). When
 * multi-threaded and any MAP_SHARED mapping has been created (g_shared_va_ever != 0), holds
 * g_mem_lock across the shared-VMA check and probe; otherwise probes lock-free. */
static void push_inline_out_cap(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                uint64_t va, size_t len, int single_threaded,
                                uint32_t cap_flags) {
    uint8_t idx = slot->inline_out_cap_cnt;
    if (idx >= NATIVE_INLINE_MAX_SLICES || len == 0 || len > NATIVE_INLINE_OUT_MAX) {
        return;
    }
    if (!in_guest_va(va, len)) return;
    long probe_rc = -1;
    if (single_threaded) {
        if (g_shared_va_overflow != 0) return;
        if (g_shared_va_cnt != 0 &&
            tracked_va_has_flag_locked(va, len, VA_FLAG_SHARED)) {
            return;
        }
        probe_rc = safe_probe_writable(tctx, (void *)(uintptr_t)va, len, g_page_mask);
    } else if (__atomic_load_n(&g_shared_va_ever, __ATOMIC_ACQUIRE) == 0) {
        probe_rc = safe_probe_writable(tctx, (void *)(uintptr_t)va, len, g_page_mask);
    } else {
        lock_acquire(&g_mem_lock);
        if (!g_shared_va_overflow &&
            (g_shared_va_cnt == 0 ||
             !tracked_va_has_flag_locked(va, len, VA_FLAG_SHARED))) {
            /* fault_handler never acquires g_mem_lock on fault_recover_pc recovery. */
            probe_rc = safe_probe_writable(tctx, (void *)(uintptr_t)va, len, g_page_mask);
        }
        lock_release(&g_mem_lock);
    }
    if (probe_rc == 0) {
        slot->inline_out_caps[idx].va = va;
        slot->inline_out_caps[idx].off = 0;
        slot->inline_out_caps[idx].len = (uint16_t)len;
        slot->inline_out_caps[idx].flags = cap_flags;
        slot->inline_out_cap_cnt = (uint8_t)(idx + 1u);
    }
}

/* Registers an inline output capability for stateless syscalls (stat/readlink/getcwd/statfs,
 * single-page pread64/preadv, ppoll pollfds, pure-query signal syscalls) without LL/SC
 * pre-probing or g_mem_lock: if the destination VA is unwritable, core/kernel has mutated zero
 * state and apply_inline_out_slices catches the fault cleanly -> -EFAULT. */
static inline void push_inline_out_cap_stateless(struct NativeSlot *slot,
                                                 uint64_t va, size_t len) {
    uint8_t idx = slot->inline_out_cap_cnt;
    if (idx >= NATIVE_INLINE_MAX_SLICES || len == 0 || len > NATIVE_INLINE_OUT_MAX) {
        return;
    }
    if (!in_guest_va(va, len)) return;
    slot->inline_out_caps[idx].va = va;
    slot->inline_out_caps[idx].off = 0;
    slot->inline_out_caps[idx].len = (uint16_t)len;
    slot->inline_out_caps[idx].flags = INLINE_OUT_CAP_STATELESS;
    slot->inline_out_cap_cnt = (uint8_t)(idx + 1u);
}

static void stage_inline_query_or_swap(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                       size_t *in_used, uint64_t in_va, uint64_t out_va,
                                       size_t sz, int single_threaded) {
    if (in_va != 0) {
        push_inline_in(tctx, slot, in_used, in_va, sz);
    }
    if (out_va != 0) {
        if (in_va == 0) {
            push_inline_out_cap_stateless(slot, out_va, sz);
        } else if (single_threaded) {
            push_inline_out_cap(tctx, slot, out_va, sz, 1, INLINE_OUT_CAP_PROBED);
        }
    }
}

static void stage_inline_writev(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                size_t *in_used, uint64_t fd, uint64_t iov_va, uint64_t iovcnt) {
    if ((int32_t)fd < 0 || iovcnt == 0 || iovcnt > 3 || iov_va == 0) return;
    int iv_off = push_inline_in(tctx, slot, in_used, iov_va,
                                (size_t)iovcnt * sizeof(struct k_iovec));
    if (iv_off < 0) return;
    for (size_t k = 0; k < (size_t)iovcnt; k++) {
        struct k_iovec iv;
        memcpy(&iv, slot->inline_in + iv_off + k * sizeof(iv), sizeof(iv));
        if (iv.iov_len > 0) {
            push_inline_in(tctx, slot, in_used, (uint64_t)(uintptr_t)iv.iov_base, iv.iov_len);
        }
    }
}

static void stage_inline_readv(struct ThreadCtx *tctx, struct NativeSlot *slot,
                               size_t *in_used, uint64_t fd, uint64_t iov_va, uint64_t iovcnt,
                               int single_threaded, int is_positional) {
    if ((int32_t)fd < 0 || iovcnt != 1 || iov_va == 0) return;
    int iv_off = push_inline_in(tctx, slot, in_used, iov_va, sizeof(struct k_iovec));
    if (iv_off < 0) return;
    struct k_iovec iv;
    memcpy(&iv, slot->inline_in + iv_off, sizeof(iv));
    if (iv.iov_len == 0) return;
    size_t cap = (iv.iov_len > NATIVE_INLINE_OUT_MAX) ? (size_t)NATIVE_INLINE_OUT_MAX
                                                      : (size_t)iv.iov_len;
    uint64_t base = (uint64_t)(uintptr_t)iv.iov_base;
    if (is_positional && (((base & (g_page_size - 1ULL)) + (uint64_t)cap) <= g_page_size)) {
        push_inline_out_cap_stateless(slot, base, cap);
    } else {
        uint32_t cflags = single_threaded ? INLINE_OUT_CAP_PROBED : INLINE_OUT_CAP_MT_NONSTREAM;
        push_inline_out_cap(tctx, slot, base, cap, single_threaded, cflags);
    }
}

static void stage_inline_sendmsg(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                 size_t *in_used, uint64_t fd, uint64_t msg_va) {
    if ((int32_t)fd < 0) return;
    int hdr_off = push_inline_in(tctx, slot, in_used, msg_va, sizeof(struct k_msghdr));
    if (hdr_off < 0) return;

    struct k_msghdr mh;
    memcpy(&mh, slot->inline_in + hdr_off, sizeof(mh));
    if (mh.msg_iovlen >= 1 && mh.msg_iovlen <= 2 && mh.msg_iov != 0) {
        int iv_off = push_inline_in(tctx, slot, in_used,
                                    (uint64_t)(uintptr_t)mh.msg_iov,
                                    mh.msg_iovlen * sizeof(struct k_iovec));
        if (iv_off >= 0) {
            for (size_t k = 0; k < mh.msg_iovlen; k++) {
                struct k_iovec iv;
                memcpy(&iv, slot->inline_in + iv_off + k * sizeof(iv), sizeof(iv));
                push_inline_in(tctx, slot, in_used,
                               (uint64_t)(uintptr_t)iv.iov_base, iv.iov_len);
            }
        }
    }
    if (mh.msg_control != 0 && mh.msg_controllen <= 256) {
        push_inline_in(tctx, slot, in_used,
                       (uint64_t)(uintptr_t)mh.msg_control, mh.msg_controllen);
    }
}

static void stage_inline_recvmsg(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                 size_t *in_used, uint64_t fd, uint64_t msg_va,
                                 int single_threaded) {
    if ((int32_t)fd < 0) return;
    int hdr_off = push_inline_in(tctx, slot, in_used, msg_va, sizeof(struct k_msghdr));
    if (hdr_off < 0) return;

    struct k_msghdr mh;
    memcpy(&mh, slot->inline_in + hdr_off, sizeof(mh));
    if (single_threaded) {
        push_inline_out_cap(tctx, slot, msg_va, sizeof(struct k_msghdr), single_threaded,
                            INLINE_OUT_CAP_PROBED);
        if (mh.msg_name != 0 && mh.msg_namelen > 0 && mh.msg_namelen <= 128) {
            push_inline_out_cap(tctx, slot, (uint64_t)(uintptr_t)mh.msg_name,
                                mh.msg_namelen, single_threaded, INLINE_OUT_CAP_PROBED);
        }
    }
    if (mh.msg_iovlen >= 1 && mh.msg_iovlen <= 2 && mh.msg_iov != 0) {
        int iv_off = push_inline_in(tctx, slot, in_used,
                                    (uint64_t)(uintptr_t)mh.msg_iov,
                                    mh.msg_iovlen * sizeof(struct k_iovec));
        if (iv_off >= 0 && single_threaded) {
            for (size_t k = 0; k < mh.msg_iovlen; k++) {
                struct k_iovec iv;
                memcpy(&iv, slot->inline_in + iv_off + k * sizeof(iv), sizeof(iv));
                push_inline_out_cap(tctx, slot,
                                    (uint64_t)(uintptr_t)iv.iov_base, iv.iov_len,
                                    single_threaded, INLINE_OUT_CAP_PROBED);
            }
        }
    }
}

static void stage_inline_ioctl(struct ThreadCtx *tctx, struct NativeSlot *slot,
                               size_t *in_used, uint64_t fd, uint64_t cmd, uint64_t arg,
                               int single_threaded) {
    if ((int32_t)fd < 0) return;
    uint32_t dir = (uint32_t)((cmd >> 30) & 3u);
    size_t sz = (size_t)((cmd >> 16) & 0x3fffu);
    uint32_t tn = (uint32_t)(cmd & 0xffffu);
    int req_off = -1;
    if ((dir & 1u) != 0) {
        req_off = push_inline_in(tctx, slot, in_used, arg, sz);
        if (req_off >= 0) {
            if (tn == IOCTL_VIRTGPU_EXECBUFFER && sz >= 28) {
                uint32_t clen = 0, handles = 0;
                uint64_t cptr = 0, hptr = 0;
                memcpy(&clen, slot->inline_in + req_off + 4, 4);
                memcpy(&cptr, slot->inline_in + req_off + 8, 8);
                memcpy(&hptr, slot->inline_in + req_off + 16, 8);
                memcpy(&handles, slot->inline_in + req_off + 24, 4);
                push_inline_in(tctx, slot, in_used, cptr, clen);
                if (handles <= 64) {
                    push_inline_in(tctx, slot, in_used, hptr, (size_t)handles * 4u);
                }
            } else if (tn == IOCTL_VIRTGPU_RESOURCE_CREATE && sz >= 40) {
                uint32_t clen = 0;
                uint64_t cptr = 0;
                memcpy(&clen, slot->inline_in + req_off + 28, 4);
                memcpy(&cptr, slot->inline_in + req_off + 32, 8);
                push_inline_in(tctx, slot, in_used, cptr, clen);
            }
        }
    }
    /* Skip optimistic output staging for ioctls that install FDs or publish GEM handles so
     * core/kernel writes synchronously before committing resources. In multi-threaded mode,
     * only stage output for verified stateless query ioctls so stateful ioctls (e.g. ALSA
     * PCM rewind/forward/hw_params) cannot commit state before a concurrent mprotect EFAULT. */
    int publishes_resource = (tn == IOCTL_VIRTGPU_EXECBUFFER ||
                              tn == IOCTL_VIRTGPU_RESOURCE_CREATE ||
                              tn == IOCTL_DRM_PRIME_HANDLE_TO_FD ||
                              tn == IOCTL_DRM_PRIME_FD_TO_HANDLE ||
                              tn == IOCTL_DMABUF_EXPORT_SYNC_FILE ||
                              tn == IOCTL_NS_MNT_GET_NEXT ||
                              tn == IOCTL_NS_MNT_GET_PREV);
    int stateless_ioctl = (cmd == IOCTL_SYNC_IOC_FILE_INFO_CMD ||
                           (dir == 3u &&
                            (tn == IOCTL_DRM_VERSION ||
                             tn == IOCTL_DRM_GET_CAP ||
                             tn == IOCTL_VIRTGPU_MAP ||
                             tn == IOCTL_VIRTGPU_GETPARAM ||
                             tn == IOCTL_VIRTGPU_RESOURCE_INFO ||
                             tn == IOCTL_VIRTGPU_GET_CAPS)));
    if ((dir & 2u) != 0 && !publishes_resource && (single_threaded || stateless_ioctl)) {
        push_inline_out_cap(tctx, slot, arg, sz, single_threaded, INLINE_OUT_CAP_PROBED);
        if (cmd == IOCTL_SYNC_IOC_FILE_INFO_CMD && req_off >= 0 && sz >= ABI_SYNC_FILE_INFO_SIZE) {
            uint32_t nfences = 0;
            uint64_t fptr = 0;
            memcpy(&nfences, slot->inline_in + req_off + 40, 4);
            memcpy(&fptr, slot->inline_in + req_off + 48, 8);
            if (nfences > 0 && fptr != 0) {
                push_inline_out_cap(tctx, slot, fptr, ABI_SYNC_FENCE_INFO_SIZE, single_threaded,
                                    INLINE_OUT_CAP_PROBED);
            }
        }
    }
}

static void stage_inline_io_for_syscall(struct ThreadCtx *tctx, struct NativeSlot *slot,
                                        uint64_t nr, uint64_t a0, uint64_t a1,
                                        uint64_t a2, uint64_t a3, uint64_t a4) {
    size_t in_used = 0;
    /* In multi-threaded processes, another thread may mprotect/munmap an output buffer between
     * safe_probe_writable and apply_inline_out_slices. Stream-consuming syscalls (pipe/socket
     * read, recvfrom, recvmsg) only allow PROBED caps when single-threaded; MT `read` marks its
     * probed cap INLINE_OUT_CAP_MT_NONSTREAM so core/kernel uses it only on non-stream files
     * (regular files, proc, /dev/zero|urandom) while preserving exact EFAULT/f_pos invariants.
     * Single-page `pread64`, `ppoll` pollfds, and stat/readlink/getcwd/statfs use lock-free
     * INLINE_OUT_CAP_STATELESS caps without pre-probing in both ST and MT modes. */
    int single_threaded = (__atomic_load_n(&g_ever_multithreaded, __ATOMIC_ACQUIRE) == 0);
    switch (nr) {
    case SYS_read:
        if ((int32_t)a0 >= 0 && a2 > 0) {
            size_t cap = (a2 > NATIVE_INLINE_OUT_MAX) ? (size_t)NATIVE_INLINE_OUT_MAX : (size_t)a2;
            uint32_t cflags = single_threaded ? INLINE_OUT_CAP_PROBED : INLINE_OUT_CAP_MT_NONSTREAM;
            push_inline_out_cap(tctx, slot, a1, cap, single_threaded, cflags);
        }
        break;
    case SYS_pread64:
        if ((int32_t)a0 >= 0 && a2 > 0) {
            size_t cap = (a2 > NATIVE_INLINE_OUT_MAX) ? (size_t)NATIVE_INLINE_OUT_MAX : (size_t)a2;
            if (((a1 & (g_page_size - 1ULL)) + (uint64_t)cap) <= g_page_size) {
                /* Single-page pread64 cannot partially fault across pages and never mutates f_pos. */
                push_inline_out_cap_stateless(slot, a1, cap);
            } else {
                uint32_t cflags =
                    single_threaded ? INLINE_OUT_CAP_PROBED : INLINE_OUT_CAP_MT_NONSTREAM;
                push_inline_out_cap(tctx, slot, a1, cap, single_threaded, cflags);
            }
        }
        break;
    case SYS_getdents64:
        /* Always operates on a directory (never a consuming stream); FUSE fill_dir drops PROBED
         * caps across Cx::unlocked in MT mode. */
        if ((int32_t)a0 >= 0 && a2 > 0) {
            size_t cap = (a2 > NATIVE_INLINE_OUT_MAX) ? (size_t)NATIVE_INLINE_OUT_MAX : (size_t)a2;
            push_inline_out_cap(tctx, slot, a1, cap, single_threaded, INLINE_OUT_CAP_PROBED);
        }
        break;
    case SYS_recvfrom:
        if (single_threaded && (int32_t)a0 >= 0) {
            push_inline_out_cap(tctx, slot, a1, (size_t)a2, 1, INLINE_OUT_CAP_PROBED);
        }
        break;
    case SYS_write:
    case SYS_pwrite64:
    case SYS_sendto:
        if ((int32_t)a0 >= 0) {
            push_inline_in(tctx, slot, &in_used, a1, (size_t)a2);
        }
        break;
    case SYS_writev:
    case SYS_pwritev:
    case SYS_pwritev2:
        stage_inline_writev(tctx, slot, &in_used, a0, a1, a2);
        break;
    case SYS_readv:
        stage_inline_readv(tctx, slot, &in_used, a0, a1, a2, single_threaded, 0);
        break;
    case SYS_preadv:
        stage_inline_readv(tctx, slot, &in_used, a0, a1, a2, single_threaded, 1);
        break;
    case SYS_preadv2: {
        int is_pos = ((int64_t)a3 != -1);
        stage_inline_readv(tctx, slot, &in_used, a0, a1, a2, single_threaded, is_pos);
        break;
    }
    case SYS_epoll_ctl:
        if (a1 != EPOLL_CTL_DEL && a3 != 0) {
            push_inline_in(tctx, slot, &in_used, a3, ABI_EPOLL_EVENT_SIZE);
        }
        break;
    case SYS_epoll_pwait:
        if (a4 != 0) {
            push_inline_in(tctx, slot, &in_used, a4, ABI_SIGSET_SIZE);
        }
        break;
    case SYS_epoll_pwait2:
        if (a3 != 0) {
            push_inline_in(tctx, slot, &in_used, a3, ABI_TIMESPEC_SIZE);
        }
        if (a4 != 0) {
            push_inline_in(tctx, slot, &in_used, a4, ABI_SIGSET_SIZE);
        }
        break;
    case SYS_rt_sigaction:
        if (a3 == ABI_SIGSET_SIZE) {
            stage_inline_query_or_swap(tctx, slot, &in_used, a1, a2, ABI_SIGACTION_SIZE,
                                       single_threaded);
        }
        break;
    case SYS_rt_sigprocmask:
        if (a3 == ABI_SIGSET_SIZE) {
            stage_inline_query_or_swap(tctx, slot, &in_used, a1, a2, ABI_SIGSET_SIZE,
                                       single_threaded);
        }
        break;
    case SYS_sigaltstack:
        stage_inline_query_or_swap(tctx, slot, &in_used, a0, a1, ABI_STACK_T_SIZE,
                                   single_threaded);
        break;
    case SYS_openat2:
        if (a2 != 0 && a3 >= ABI_OPEN_HOW_SIZE && a3 <= 64u) {
            push_inline_in(tctx, slot, &in_used, a2, (size_t)a3);
        }
        break;
    case SYS_utimensat:
        if (a2 != 0) {
            push_inline_in(tctx, slot, &in_used, a2, 2u * ABI_TIMESPEC_SIZE);
        }
        break;
    case SYS_fstat:
        if ((int32_t)a0 >= 0) {
            push_inline_out_cap_stateless(slot, a1, ABI_STAT_SIZE);
        }
        break;
    case SYS_newfstatat:
        push_inline_out_cap_stateless(slot, a2, ABI_STAT_SIZE);
        break;
    case SYS_statx:
        push_inline_out_cap_stateless(slot, a4, ABI_STATX_SIZE);
        break;
    case SYS_readlinkat:
        if ((int64_t)a3 > 0) {
            size_t cap = (a3 > NATIVE_INLINE_OUT_MAX) ? (size_t)NATIVE_INLINE_OUT_MAX : (size_t)a3;
            push_inline_out_cap_stateless(slot, a2, cap);
        }
        break;
    case SYS_getcwd:
        if (a1 > 0) {
            size_t cap = (a1 > NATIVE_INLINE_OUT_MAX) ? (size_t)NATIVE_INLINE_OUT_MAX : (size_t)a1;
            push_inline_out_cap_stateless(slot, a0, cap);
        }
        break;
    case SYS_statfs:
        push_inline_out_cap_stateless(slot, a1, ABI_STATFS_SIZE);
        break;
    case SYS_fstatfs:
        if ((int32_t)a0 >= 0) {
            push_inline_out_cap_stateless(slot, a1, ABI_STATFS_SIZE);
        }
        break;
    case SYS_ppoll:
        if (a1 > 0 && a1 <= (NATIVE_INLINE_IN_MAX - 16u) / ABI_POLLFD_SIZE) {
            size_t bytes = (size_t)a1 * ABI_POLLFD_SIZE;
            push_inline_in(tctx, slot, &in_used, a0, bytes);
            push_inline_out_cap_stateless(slot, a0, bytes);
        }
        if (a2 != 0) {
            push_inline_in(tctx, slot, &in_used, a2, 16u);
            if (single_threaded) {
                push_inline_out_cap(tctx, slot, a2, 16u, 1, INLINE_OUT_CAP_PROBED);
            }
        }
        break;
    case SYS_sendmsg:
        stage_inline_sendmsg(tctx, slot, &in_used, a0, a1);
        break;
    case SYS_recvmsg:
        stage_inline_recvmsg(tctx, slot, &in_used, a0, a1, single_threaded);
        break;
    case SYS_ioctl:
        stage_inline_ioctl(tctx, slot, &in_used, a0, a1, a2, single_threaded);
        break;
    default:
        break;
    }
}

static int apply_inline_out_slices(struct ThreadCtx *tctx, const struct NativeSlot *slot) {
    uint8_t ocnt = slot->inline_out_cnt;
    if (ocnt > NATIVE_INLINE_MAX_SLICES) return -EFAULT;
    for (uint8_t i = 0; i < ocnt; i++) {
        uint64_t ova = slot->inline_out_slices[i].va;
        uint16_t ooff = slot->inline_out_slices[i].off;
        uint16_t olen = slot->inline_out_slices[i].len;
        if (olen == 0) continue;
        if ((uint32_t)ooff + (uint32_t)olen > NATIVE_INLINE_OUT_MAX ||
            !in_guest_va(ova, olen) ||
            safe_copy_to_guest(tctx, (void *)(uintptr_t)ova,
                               slot->inline_out + ooff, olen) != 0) {
            return -EFAULT;
        }
    }
    return 0;
}

/* ---- Execute host action returned by core/kernel (shared by SIGSYS and Fast-SVC) ----
 * Returns 0 for normal return to next instruction (`regs->x[0]` updated),
 * or 1 if full register context was redirected (signal delivery, sigreturn, vfork parent). */
/* Executes ACT_MLOCK_OP (mlock/munlock/mlock2/mlockall/munlockall) after core/kernel has
 * already validated guest RLIMIT_MEMLOCK and CAP_IPC_LOCK. */
static long handle_act_mlock_op(uint32_t sys_nr, uint64_t addr, uint64_t len, uint64_t flags) {
    if (sys_nr == SYS_mlockall) {
        long rc = sc1(SYS_mlockall, (long)addr);
        return (rc == -ENOMEM || rc == -EPERM) ? 0 : rc;
    }
    if (sys_nr == SYS_munlockall) {
        return sc1(SYS_munlockall, 0);
    }
    if (sys_nr != SYS_mlock && sys_nr != SYS_munlock && sys_nr != SYS_mlock2) {
        return -EINVAL;
    }
    if (len >= NATIVE_GUEST_VA_LIMIT || addr >= NATIVE_GUEST_VA_LIMIT) {
        return -ENOMEM;
    }
    uint64_t lo = page_down(addr);
    uint64_t end = (len == 0) ? (lo + g_page_size) : page_up(addr + len);
    if (end < lo || !in_guest_va(lo, end - lo)) {
        return -ENOMEM;
    }
    lock_acquire(&g_mem_lock);
    int prot_ov = overlaps_protected_va_locked(lo, end - lo);
    lock_release(&g_mem_lock);
    if (prot_ov) {
        return -ENOMEM;
    }

    long rc = (sys_nr == SYS_mlock2)
                  ? sc3(SYS_mlock2, (long)addr, (long)len, (long)flags)
                  : sc2((long)sys_nr, (long)addr, (long)len);
    if ((sys_nr == SYS_mlock || sys_nr == SYS_mlock2) &&
        (rc == -ENOMEM || rc == -EPERM) && len > 0) {
        /* If an unprivileged host container denied RLIMIT_MEMLOCK after guest limits already
         * passed, verify contiguity and non-PROT_NONE accessibility (unless MLOCK_ONFAULT). */
        struct MlockRangeCtx mctx;
        mctx.cur = lo;
        mctx.end = end;
        mctx.require_accessible = !(sys_nr == SYS_mlock2 && (flags & MLOCK_ONFAULT) != 0);
        mctx.ok = 1;
        lock_acquire(&g_mem_lock);
        int scan_rc = scan_proc_self_maps(mlock_range_check_cb, &mctx);
        lock_release(&g_mem_lock);
        if (scan_rc == 0 && mctx.ok && mctx.cur == end) {
            return 0;
        }
    }
    return rc;
}

/* Returns 1 if a Fast-SVC RPC must capture live FP/NEON and TPIDR_EL0 eagerly before entering
 * rpc_exchange (ptrace/seccomp active, non-syscall RPCs, clone/sigreturn, or self-signal calls). */
static inline int should_capture_fp_eagerly(uint32_t op, uint64_t nr) {
    if (op != RPC_SYSCALL) return 1;
    uint32_t hdr_flags = __atomic_load_n(&g_shm->hdr.hdr_flags, __ATOMIC_ACQUIRE);
    if ((hdr_flags & HDR_FLAG_NO_LOCAL_SYSCALLS) != 0) return 1;
    return nr == SYS_clone || nr == SYS_clone3 || nr == SYS_rt_sigreturn ||
           nr == SYS_kill || nr == SYS_tkill || nr == SYS_tgkill ||
           nr == SYS_rt_sigqueueinfo || nr == SYS_rt_tgsigqueueinfo;
}

/* Populates guest k_fpsimd_ctx frames written by signal::setup_frame while FP was lazy. */
static void patch_lazy_fp_sigframes(struct ThreadCtx *tctx, const struct NativeSlot *slot,
                                    const struct GuestStartRegs *regs, uint32_t aux_u32,
                                    uint64_t aux0, uint64_t aux1, uint64_t aux2, uint64_t aux3) {
    uint32_t nframes = (aux_u32 >> 8) & 0xffu;
    if (nframes > 64u) nframes = 64u;
    uint64_t aux_frames[4] = { aux0, aux1, aux2, aux3 };
    uint32_t fp_hdr[2] = { regs->fpsr, regs->fpcr };
    for (uint32_t i = 0; i < nframes; i++) {
        uint64_t fp_va = (nframes <= 4u) ? aux_frames[i] : slot->v[i];
        if (in_guest_va(fp_va, sizeof(struct k_fpsimd_ctx))) {
            safe_copy_to_guest(tctx,
                               (uint8_t *)(uintptr_t)(fp_va + offsetof(struct k_fpsimd_ctx, fpsr)),
                               fp_hdr, sizeof(fp_hdr));
            safe_copy_to_guest(tctx,
                               (uint8_t *)(uintptr_t)(fp_va + offsetof(struct k_fpsimd_ctx, vregs)),
                               regs->v, sizeof(regs->v));
        }
    }
}

static int handle_rpc_loop_regs(struct ThreadCtx *tctx, struct GuestStartRegs *regs,
                                uint32_t op, uint64_t nr,
                                uint64_t a0, uint64_t a1, uint64_t a2,
                                uint64_t a3, uint64_t a4, uint64_t a5,
                                uint64_t kick_restart, uint64_t unmap_seq_tag,
                                int fp_lazy) {
    struct NativeSlot *slot = &g_shm->slots[tctx->slot_idx];
    int force_jump = 0;
    int keep_fp_lazy = 0;
    int keep_regs_lazy = 0;

    slot->op = op;
    slot->nr = nr;
    slot->args[0] = a0;
    slot->args[1] = a1;
    slot->args[2] = a2;
    slot->args[3] = a3;
    slot->args[4] = a4;
    slot->args[5] = a5;
    slot->aux0 = kick_restart;
    slot->aux1 = unmap_seq_tag;
    clear_slot_inline_io(slot);
    if (op == RPC_SYSCALL) {
        maybe_fill_inline_path(tctx, slot, nr, a1);
        stage_inline_io_for_syscall(tctx, slot, nr, a0, a1, a2, a3, a4);
    }
    if (fp_lazy) {
        if (should_capture_fp_eagerly(op, nr)) {
            save_live_fp_state(regs);
            save_regs_to_slot(slot, regs);
        } else {
            keep_fp_lazy = 1;
            keep_regs_lazy = 1;
            save_core_to_slot(slot, regs);
        }
    } else {
        save_regs_to_slot(slot, regs);
    }

    uint32_t spin_op = op;
    for (;;) {
        rpc_exchange(slot, spin_ticks_for_rpc(tctx, spin_op, nr, a1, a2, a3, a4));
        spin_op = op;
        /* Keep the hot ACT_RESUME fast path strictly on Cache Line 0 (`action`, `ret`,
         * `reply_flags`); defer CL1/CL2 `aux0..aux3` loads to actions that actually use them. */
        uint32_t action = slot->action;
        uint64_t ret = slot->ret;

        if (action == ACT_RESUME) {
            uint32_t rflags = slot->reply_flags;
            if (op == RPC_FORK_DONE && ret == 0) {
                uint32_t aux_u32 = slot->aux_u32;
                /* Fork child: refresh guest_tid from shared header and apply any child stack /
                 * CLONE_SETTLS passed to clone() without CLONE_VM. */
                tctx->guest_tid = (int32_t)__atomic_load_n(&g_shm->hdr.ids[0], __ATOMIC_ACQUIRE);
                if ((aux_u32 & FORK_RESUME_SET_SP) != 0) {
                    regs->sp = slot->aux0;
                    force_jump = 1;
                }
                if ((aux_u32 & FORK_RESUME_SET_TLS) != 0) {
                    uint64_t tls = slot->aux1;
                    regs->tpidr = tls;
                    __asm__ volatile("msr tpidr_el0, %0" :: "r"(tls));
                    force_jump = 1;
                }
            }
            if ((rflags & REPLY_FLAG_INLINE_OUT) != 0) {
                if (apply_inline_out_slices(tctx, slot) != 0) {
                    ret = (uint64_t)(-EFAULT);
                }
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            if (op == RPC_SYSCALL || op == RPC_FORK_DONE || op == RPC_VFORK_WAIT ||
                op == RPC_MAP_DONE) {
                regs->x[0] = ret;
            }
            if (force_jump && keep_fp_lazy) {
                save_live_fp_state(regs);
            }
            return force_jump;
        }

        if (action == ACT_FETCH_FP) {
            if (keep_fp_lazy) {
                save_live_fp_state(regs);
                keep_fp_lazy = 0;
            }
            if (keep_regs_lazy) {
                save_regs_to_slot(slot, regs);
                keep_regs_lazy = 0;
            } else {
                save_fp_to_slot(slot, regs);
            }
            slot->op = RPC_FP_SYNCED;
            clear_slot_inline_io(slot);
            spin_op = RPC_FP_SYNCED;
            continue;
        }

        uint32_t aux_u32 = slot->aux_u32;
        uint64_t aux0 = slot->aux0;
        uint64_t aux1 = slot->aux1;
        uint64_t aux2 = slot->aux2;
        uint64_t aux3 = slot->aux3;

        if (action == ACT_DELIVER_SIG || action == ACT_SIGRETURN) {
            if (action == ACT_DELIVER_SIG && (aux_u32 & DELIVER_SIG_KEEP_LIVE_FP) != 0) {
                save_live_fp_state(regs);
                patch_lazy_fp_sigframes(tctx, slot, regs, aux_u32, aux0, aux1, aux2, aux3);
                restore_gprs_from_slot(regs, slot);
            } else {
                restore_regs_from_slot(regs, slot);
                if (action == ACT_SIGRETURN && keep_fp_lazy) {
                    uint64_t tp = 0;
                    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
                    regs->tpidr = tp;
                }
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            return 1;
        }

        if (action == ACT_EXIT_THREAD) {
            /* Wake any robust futexes marked FUTEX_OWNER_DIED by core/kernel before
             * clear_child_tid, then wake pthread_join waiters directly on host futex. */
            uint64_t rwakes[4] = { aux1, aux2, aux3, slot->aux4 };
            for (int i = 0; i < 4; i++) {
                uint64_t wa = rwakes[i];
                if (wa != 0 && in_guest_va(wa, 4) && (wa & 3ULL) == 0) {
                    sc6(SYS_futex, (long)wa, FUTEX_WAKE, 1, 0, 0, 0);
                }
            }
            if (aux0 != 0 && in_guest_va(aux0, 4) && (aux0 & 3ULL) == 0) {
                if (safe_store_u32_guest(tctx, (uint32_t *)(uintptr_t)aux0, 0u) == 0) {
                    sc6(SYS_futex, (long)aux0, FUTEX_WAKE, 1, 0, 0, 0);
                }
            }
            uint64_t all_sigs = ~0ULL;
            sc4(SYS_rt_sigprocmask, SIG_SETMASK, (long)&all_sigs, 0, 8);
            exit_thread_releasing_slot(&slot->state);
        }

        if (action == ACT_EXIT_GROUP) {
            uint64_t rwakes[4] = { aux1, aux2, aux3, slot->aux4 };
            for (int i = 0; i < 4; i++) {
                uint64_t wa = rwakes[i];
                if (wa != 0 && in_guest_va(wa, 4) && (wa & 3ULL) == 0) {
                    sc6(SYS_futex, (long)wa, FUTEX_WAKE, 1, 0, 0, 0);
                }
            }
            __atomic_store_n(&slot->state, SLOT_FREE, __ATOMIC_RELEASE);
            host_exit_group(0);
        }

        if (action == ACT_MAP_FD) {
            /* aux0=addr, aux1=len, aux2=off, aux3=flags, aux4=map_seq,
             * aux_u32=prot|MAP_FD_FLAG_*, ret=hold_id */
            uint64_t map_seq = slot->aux4;
            uint64_t mlen = 0;
            uint64_t commit_seq = 0;
            uint32_t overwritten_tracked = 0;
            uint64_t unmap_seq_tag = 0ULL;
            long map_res = handle_act_map_fd(slot, aux_u32, aux0, aux1, aux2, aux3, map_seq, ret,
                                             &mlen, &commit_seq, &overwritten_tracked,
                                             &unmap_seq_tag);
            if ((aux_u32 & MAP_FD_FLAG_ACK_VA) != 0) {
                op = RPC_MAP_DONE;
                slot->op = RPC_MAP_DONE;
                slot->aux0 = (uint64_t)map_res;
                slot->aux1 = mlen;
                slot->aux2 = commit_seq;
                slot->aux3 = (overwritten_tracked & VA_FLAG_TRACKED) ? 1ULL : 0ULL;
                clear_slot_inline_io(slot);
                continue;
            }
            if ((overwritten_tracked & VA_FLAG_TRACKED) != 0 &&
                (map_res < 0 || map_seq == 0)) {
                uint64_t unmap_va = (map_res >= 0) ? (uint64_t)map_res : aux0;
                int j = handle_rpc_loop_regs(tctx, regs, RPC_UNMAP_NOTIFY, 0,
                                             unmap_va, mlen, commit_seq, 0, 0, 0, 0,
                                             unmap_seq_tag, keep_fp_lazy);
                if (!j) regs->x[0] = (uint64_t)map_res;
                return j || force_jump;
            }
            if ((overwritten_tracked & VA_FLAG_PINNED) != 0 && map_res >= 0 && map_seq != 0) {
                /* A concurrent thread installed a pinned GPU/ALSA mapping at this VA after our
                 * BKL staging check: trigger an immediate deferred drain (no-op unmap(0, 0)) so
                 * the overwritten Arc<dyn Mapping> drops immediately while keeping the new label. */
                int j = handle_rpc_loop_regs(tctx, regs, RPC_UNMAP_NOTIFY, 0,
                                             0, 0, 0, 0, 0, 0, 0, 0ULL, keep_fp_lazy);
                if (!j) regs->x[0] = (uint64_t)map_res;
                return j || force_jump;
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (uint64_t)map_res;
            return force_jump;
        }

        if (action == ACT_UNMAP) {
            uint64_t ulen = page_up_guest_len(aux1);
            long rc = -EINVAL;
            if (is_page_aligned(aux0) && ulen > 0 && in_guest_va(aux0, ulen)) {
                lock_acquire(&g_mem_lock);
                if (!overlaps_protected_va_locked(aux0, ulen)) {
                    rc = sc2(SYS_munmap, (long)aux0, (long)ulen);
                    if (rc == 0) {
                        islands_cleanup_on_munmap_locked(aux0, ulen);
                        tracked_va_remove_range_locked(aux0, ulen);
                        free_va_record_locked(aux0, ulen);
                    }
                }
                lock_release(&g_mem_lock);
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (uint64_t)rc;
            return force_jump;
        }

        if (action == ACT_MLOCK_OP) {
            long rc = handle_act_mlock_op(aux_u32, aux0, aux1, aux2);
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (uint64_t)rc;
            return force_jump;
        }

        if (action == ACT_MAP_ANON) {
            uint64_t mlen = page_up_guest_len(aux1);
            uint32_t hit = 0;
            uint64_t unmap_commit_seq = 0ULL;
            uint64_t unmap_seq_tag = 0ULL;
            lock_acquire(&g_mem_lock);
            long map_res = map_guest_region_locked(aux0, aux1, aux_u32 & 7u,
                                                   (uint32_t)aux3 | MAP_ANONYMOUS, -1, 0);
            if (map_res >= 0 && mlen > 0) {
                if ((aux3 & MAP_FIXED) != 0) {
                    islands_cleanup_on_munmap_locked((uint64_t)map_res, mlen);
                    hit = tracked_va_remove_range_locked((uint64_t)map_res, mlen);
                    if ((hit & VA_FLAG_TRACKED) != 0) {
                        unmap_commit_seq = ++g_map_commit_seq;
                        unmap_seq_tag = alloc_unmap_seq_locked();
                    }
                }
                if ((aux3 & MAP_SHARED) != 0) {
                    tracked_va_add_locked((uint64_t)map_res, mlen, VA_FLAG_SHARED, 0);
                }
            }
            lock_release(&g_mem_lock);
            if (map_res >= 0 && (hit & VA_FLAG_TRACKED) != 0) {
                uint64_t saved = (uint64_t)map_res;
                int j = handle_rpc_loop_regs(tctx, regs, RPC_UNMAP_NOTIFY, 0,
                                             saved, mlen, unmap_commit_seq, 0, 0, 0, 0,
                                             unmap_seq_tag, keep_fp_lazy);
                if (!j) regs->x[0] = saved;
                return j || force_jump;
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (uint64_t)map_res;
            return force_jump;
        }

        if (action == ACT_CLONE_THREAD) {
            if (keep_fp_lazy) {
                save_live_fp_state(regs);
                keep_fp_lazy = 0;
            }
            /* aux_u32 = child_slot_idx, aux0 = child_sp (0=inherit), aux1 = child_tls,
             * aux2 = guest_clone_flags, aux3 = sync mode (1=vfork, 2=traced sync), ret = child_vtid */
            long clone_rc = handle_act_clone_thread(regs, aux_u32, aux0, aux1, aux2,
                                                    (int32_t)ret, aux3 == 2ULL);
            if (aux3 != 0) {
                /* CLONE_VFORK: child may overwrite parent's guest stack below sp, so resume parent
                 * via jump_guest_regs from host-stack `regs` instead of reading guest stub frame! */
                force_jump = 1;
                op = RPC_VFORK_WAIT;
                slot->op = RPC_VFORK_WAIT;
                slot->aux0 = (uint64_t)clone_rc;
                clear_slot_inline_io(slot);
                continue;
            }
            __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
            regs->x[0] = (clone_rc >= 0) ? ret : (uint64_t)clone_rc;
            return force_jump;
        }

        if (action == ACT_FORK_PROC) {
            int fast_resume = (slot->aux0 & FORK_OPT_FAST_RESUME) != 0ULL;
            /* Receive [child_shm_fd, child_ctrl_fd] over ctrl_sock */
            uint8_t dummy = 0;
            int rfds[2] = { -1, -1 };
            int nfds = 0;
            lock_acquire(&g_ctrl_lock);
            long rr = recv_ctrl(&dummy, 1, rfds, 2, &nfds);
            lock_release(&g_ctrl_lock);
            signal_ctrl_rx();

            if (rr < 0 || nfds != 2 || rfds[0] < 0 || rfds[1] < 0) {
                if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
                if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
                op = RPC_FORK_DONE;
                slot->op = RPC_FORK_DONE;
                slot->aux0 = (uint64_t)(-EAGAIN);
                clear_slot_inline_io(slot);
                continue;
            }
            int child_shm_fd = rfds[0];
            int child_ctrl_fd = rfds[1];

            /* Acquire locks around fork() so child inherits unlocked state cleanly.
             * Clear any pending parent kick across clone() so the child inherits 0 while
             * preserving any new SIGUSR2 delivered to the child after clone() returns. */
            lock_acquire(&g_mem_lock);
            lock_acquire(&g_ctrl_lock);
            uint32_t fork_unmap_seq =
                __atomic_load_n(&g_shm->hdr.unmap_tx_seq, __ATOMIC_ACQUIRE);
            uint32_t saved_parent_kick =
                __atomic_exchange_n(&tctx->pending_kick, 0u, __ATOMIC_ACQ_REL);
            long fpid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
            if (fpid == 0) {
                slot = fork_child_reinit(tctx, child_shm_fd, child_ctrl_fd, fast_resume);
                if (fast_resume) {
                    regs->x[0] = 0;
                    __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
                    return force_jump;
                }
                op = RPC_FORK_DONE;
                continue;
            }
            if (saved_parent_kick != 0u) {
                __atomic_store_n(&tctx->pending_kick, 1u, __ATOMIC_RELEASE);
            }
            /* ---- Parent process ---- */
            lock_release(&g_ctrl_lock);
            lock_release(&g_mem_lock);
            sc1(SYS_close, child_shm_fd);
            sc1(SYS_close, child_ctrl_fd);

            op = RPC_FORK_DONE;
            slot->op = RPC_FORK_DONE;
            slot->aux0 = (uint64_t)fpid;
            slot->aux1 = (uint64_t)fork_unmap_seq;
            clear_slot_inline_io(slot);
            continue;
        }

        /* Unknown action: resume safely */
        __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
        return force_jump;
    }
}

struct KernelUnmapList {
    uint64_t addr[2];
    uint64_t len[2];
    uint64_t commit_seq[2];
    uint64_t seq_tag[2];
    uint32_t cnt;
    uint32_t has_mremap;
    uint64_t mremap_old_addr;
    uint64_t mremap_old_len;
    uint64_t mremap_new_len;
    uint64_t mremap_flags;
    uint64_t mremap_new_addr;
    uint64_t mremap_seq;
    uint64_t mremap_seq_tag;
};

static inline void unmap_list_set_mremap_locked(struct KernelUnmapList *unmaps,
                                                uint64_t old_addr, uint64_t old_len,
                                                uint64_t new_len, uint64_t flags,
                                                uint64_t new_addr) {
    if (unmaps) {
        unmaps->has_mremap = 1u;
        unmaps->mremap_old_addr = old_addr;
        unmaps->mremap_old_len = old_len;
        unmaps->mremap_new_len = new_len;
        unmaps->mremap_flags = flags;
        unmaps->mremap_new_addr = new_addr;
        unmaps->mremap_seq = ++g_map_commit_seq;
        unmaps->mremap_seq_tag = alloc_unmap_seq_locked();
    }
}

static inline void unmap_list_push_locked(struct KernelUnmapList *unmaps,
                                          uint64_t addr, uint64_t len) {
    if (unmaps && unmaps->cnt < 2) {
        unmaps->addr[unmaps->cnt] = addr;
        unmaps->len[unmaps->cnt] = len;
        unmaps->commit_seq[unmaps->cnt] = ++g_map_commit_seq;
        unmaps->seq_tag[unmaps->cnt] = alloc_unmap_seq_locked();
        unmaps->cnt++;
    }
}

static uint32_t release_guest_range_locked(uint64_t addr, uint64_t len, int record_free,
                                           struct KernelUnmapList *unmaps) {
    islands_cleanup_on_munmap_locked(addr, len);
    if (record_free) {
        free_va_record_locked(addr, len);
    }
    uint32_t hit = tracked_va_remove_range_locked(addr, len);
    if ((hit & VA_FLAG_TRACKED) != 0) {
        unmap_list_push_locked(unmaps, addr, len);
    }
    return hit;
}

static uint32_t query_proc_maps_prot_locked(uint64_t addr);

/* ---- Helper-local mprotect with Android 17 SELinux PROT_EXEC fallback ---- */
static long handle_mprotect(struct ThreadCtx *tctx, uint64_t addr, uint64_t len, uint64_t prot) {
    if (!is_page_aligned(addr)) return -EINVAL;
    if (len == 0) return 0;
    uint64_t alen = page_up_guest_len(len);
    if (alen == 0 || !in_guest_va(addr, alen)) return -ENOMEM;

    uint64_t p_extra = prot & ~7ULL;
    uint32_t p = (uint32_t)(prot & 7ULL);
    uint32_t hdr_flags = __atomic_load_n(&g_shm->hdr.hdr_flags, __ATOMIC_ACQUIRE);

    lock_acquire(&g_mem_lock);
    if (overlaps_protected_va_locked(addr, alen)) {
        lock_release(&g_mem_lock);
        return -ENOMEM;
    }
    int no_exec = g_no_exec_va_overflow ||
                  tracked_va_has_flag_locked(addr, alen, VA_FLAG_NO_EXEC);
    if ((p & PROT_WRITE) != 0 &&
        (g_no_write_va_overflow || tracked_va_has_flag_locked(addr, alen, VA_FLAG_NO_WRITE))) {
        lock_release(&g_mem_lock);
        return -EACCES;
    }
    if ((p & PROT_EXEC) != 0 && no_exec) {
        lock_release(&g_mem_lock);
        return -EACCES;
    }
    if ((hdr_flags & HDR_FLAG_MDWE) != 0 && (p & PROT_EXEC) != 0) {
        if ((p & PROT_WRITE) != 0 || (query_proc_maps_prot_locked(addr) & PROT_EXEC) == 0) {
            lock_release(&g_mem_lock);
            return -EACCES;
        }
    }
    int want_rie = ((hdr_flags & HDR_FLAG_READ_IMPLIES_EXEC) != 0 &&
                    (p & PROT_READ) != 0 && (p & PROT_EXEC) == 0 &&
                    !((hdr_flags & HDR_FLAG_MDWE) != 0 && (p & PROT_WRITE) != 0));
    if (want_rie && !no_exec) {
        p |= PROT_EXEC;
    } else if (want_rie && no_exec && !g_no_exec_va_overflow) {
        /* Mixed range spanning both normal and noexec-mount mappings: apply READ_IMPLIES_EXEC
         * per sub-range so normal VMAs gain PROT_EXEC while noexec VMAs stay non-executable. */
        uint64_t cur = addr;
        uint64_t end = addr + alen;
        long r_mix = 0;
        while (cur < end) {
            uint64_t seg_end = end;
            int seg_no_exec = 0;
            for (uint32_t i = 0; i < g_tracked_va_cnt; i++) {
                if ((g_tracked_vas[i].flags & VA_FLAG_NO_EXEC) == 0) continue;
                uint64_t es = g_tracked_vas[i].start;
                uint64_t ee = g_tracked_vas[i].end;
                if (ee <= cur || es >= end) continue;
                if (es <= cur) {
                    seg_no_exec = 1;
                    if (ee < seg_end) seg_end = ee;
                    break;
                }
                if (es < seg_end) seg_end = es;
            }
            uint64_t seg_prot = (uint64_t)(seg_no_exec ? p : (p | PROT_EXEC)) | p_extra;
            r_mix = sc3(SYS_mprotect, (long)cur, (long)(seg_end - cur), (long)seg_prot);
            if (r_mix < 0) break;
            cur = seg_end;
        }
        lock_release(&g_mem_lock);
        return r_mix;
    }
    lock_release(&g_mem_lock);

    long r = sc3(SYS_mprotect, (long)addr, (long)alen, (long)((uint64_t)p | p_extra));
    if (r == -EACCES && (p & PROT_EXEC) != 0) {
        /* Copy-to-anonymous fallback when SELinux denies PROT_EXEC on a private app_data_file
         * mapping. NEVER replace MAP_SHARED or pinned mappings, and protect the guest read
         * with fault recovery so PROT_NONE / unmapped / truncated pages fail cleanly. */
        lock_acquire(&g_mem_lock);
        if (g_shared_va_overflow ||
            tracked_va_has_flag_locked(addr, alen, VA_FLAG_SHARED | VA_FLAG_PINNED)) {
            lock_release(&g_mem_lock);
            return r;
        }
        long tmp = sc6(SYS_mmap, 0, (long)alen, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (tmp < 0) {
            lock_release(&g_mem_lock);
            return r;
        }
        long cp = safe_copy_from_guest(tctx, (void *)tmp,
                                       (const void *)(uintptr_t)addr, (size_t)alen);
        if (cp < 0) {
            sc2(SYS_munmap, tmp, (long)alen);
            lock_release(&g_mem_lock);
            return r;
        }
        long rm = sc6(SYS_mmap, (long)addr, (long)alen, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (rm == (long)addr) {
            memcpy((void *)(uintptr_t)addr, (const void *)tmp, (size_t)alen);
            clear_icache(addr, alen);
            r = sc3(SYS_mprotect, (long)addr, (long)alen, (long)p);
            if (r == 0) {
                tracked_va_add_locked(addr, alen, VA_FLAG_FILE_ANON, 0);
            }
        }
        sc2(SYS_munmap, tmp, (long)alen);
        lock_release(&g_mem_lock);
    }
    return r;
}

/* ---- Helper-local brk ---- */
static long handle_brk(uint64_t req) {
    lock_acquire(&g_mem_lock);
    if (req == 0 || req < g_brk_start || req >= g_brk_limit) {
        long cur = (long)g_brk_cur;
        lock_release(&g_mem_lock);
        return cur;
    }
    uint64_t old_end = page_up(g_brk_cur);
    uint64_t new_end = page_up(req);
    if (new_end > old_end) {
        uint32_t hdr_flags = __atomic_load_n(&g_shm->hdr.hdr_flags, __ATOMIC_ACQUIRE);
        uint32_t bprot = PROT_READ | PROT_WRITE;
        if ((hdr_flags & HDR_FLAG_READ_IMPLIES_EXEC) != 0 &&
            (hdr_flags & HDR_FLAG_MDWE) == 0) {
            bprot |= PROT_EXEC;
        }
        long r = sc6(SYS_mmap, (long)old_end, (long)(new_end - old_end),
                     (long)bprot,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (r == (long)old_end) {
            g_brk_cur = req;
        }
    } else if (new_end < old_end) {
        sc2(SYS_munmap, (long)new_end, (long)(old_end - new_end));
        g_brk_cur = req;
    } else {
        g_brk_cur = req;
    }
    long cur = (long)g_brk_cur;
    lock_release(&g_mem_lock);
    return cur;
}

/* Returns 1 if [start, start + len) overlaps any executable segment patched for Fast-SVC. */
static int overlaps_fast_island_seg_locked(uint64_t start, uint64_t len) {
    if (len == 0) return 0;
    uint64_t end = start + len;
    uint32_t hi = g_island_hi;
    for (uint32_t i = 0; i < hi; i++) {
        if (g_islands[i].island_va != 0 &&
            ranges_overlap(start, end, g_islands[i].seg_start, g_islands[i].seg_end)) {
            return 1;
        }
    }
    return 0;
}

struct MapsProtCtx {
    uint64_t addr;
    uint32_t prot;
};

static int maps_prot_scan_cb(uint64_t start, uint64_t end, uint32_t prot, int is_shared,
                             void *arg) {
    (void)is_shared;
    struct MapsProtCtx *ctx = (struct MapsProtCtx *)arg;
    if (start > ctx->addr) return 1;
    if (ctx->addr >= start && ctx->addr < end) {
        ctx->prot = prot;
        return 1;
    }
    return 0;
}

/* Queries current host prot flags (PROT_READ|PROT_WRITE|PROT_EXEC) for the VMA containing `addr`
 * by scanning /proc/self/maps. Falls back to PROT_READ|PROT_EXEC if /proc/self/maps is unreadable. */
static uint32_t query_proc_maps_prot_locked(uint64_t addr) {
    struct MapsProtCtx ctx = { .addr = addr, .prot = PROT_READ | PROT_EXEC };
    scan_proc_self_maps(maps_prot_scan_cb, &ctx);
    return ctx.prot;
}

struct SingleVmaCtx {
    uint64_t lo;
    uint64_t hi;
    int covered;
};

static int single_vma_scan_cb(uint64_t start, uint64_t end, uint32_t prot, int is_shared,
                              void *arg) {
    (void)prot;
    (void)is_shared;
    struct SingleVmaCtx *ctx = (struct SingleVmaCtx *)arg;
    if (start > ctx->lo) return 1;
    if (start <= ctx->lo && end >= ctx->hi) {
        ctx->covered = 1;
        return 1;
    }
    return end > ctx->lo ? 1 : 0;
}

/* Returns non-zero if `[lo, hi)` lies completely within a single host VMA in /proc/self/maps. */
static int range_in_single_vma_locked(uint64_t lo, uint64_t hi) {
    struct SingleVmaCtx ctx = { .lo = lo, .hi = hi, .covered = 0 };
    if (scan_proc_self_maps(single_vma_scan_cb, &ctx) != 0) return 1;
    return ctx.covered;
}

/* Emulates Linux 5.13+ file-backed MREMAP_DONTUNMAP on VA_FLAG_FILE_ANON mappings (boot ELF
 * segments and SELinux PROT_EXEC fallbacks) by copying into a scratch mapping, applying final
 * protections before atomically moving onto dst, and leaving old_addr intact. Caller holds
 * g_mem_lock. */
static long mremap_file_anon_dontunmap_locked(struct ThreadCtx *tctx, uint64_t old_addr,
                                              uint64_t old_len, uint64_t new_len, uint64_t flags,
                                              uint64_t new_addr, int old_pinned, int old_tracked,
                                              uint32_t keep_flags, uint64_t old_hold_id,
                                              struct KernelUnmapList *unmaps) {
    if ((flags & MREMAP_MAYMOVE) == 0 || old_len == 0 || old_len != new_len ||
        old_pinned || overlaps_fast_island_seg_locked(old_addr, old_len)) {
        return -EINVAL;
    }

    uint64_t dst = 0;
    int allocated_dst = 0;
    if (flags & MREMAP_FIXED) {
        if (!is_page_aligned(new_addr) ||
            ranges_overlap(old_addr, old_addr + old_len, new_addr, new_addr + new_len)) {
            return -EINVAL;
        }
        if (!in_guest_va(new_addr, new_len) || overlaps_protected_va_locked(new_addr, new_len)) {
            return -ENOMEM;
        }
        dst = new_addr;
    } else {
        long rdst = map_guest_region_locked(0, new_len, PROT_NONE,
                                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (rdst < 0) return rdst;
        dst = (uint64_t)rdst;
        allocated_dst = 1;
    }

    uint32_t dst_prot = query_proc_maps_prot_locked(old_addr);
    long err = -ENOMEM;
    long tmp = sc6(SYS_mmap, 0, (long)new_len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmp < 0) {
        err = tmp;
        goto fail_dst;
    }
    if (safe_copy_from_guest(tctx, (void *)tmp,
                             (const void *)(uintptr_t)old_addr, (size_t)new_len) < 0) {
        err = -EFAULT;
        goto fail_tmp;
    }
    if ((dst_prot & PROT_EXEC) != 0) {
        clear_icache((uint64_t)tmp, new_len);
    }
    if (dst_prot != (PROT_READ | PROT_WRITE)) {
        long mp = sc3(SYS_mprotect, tmp, (long)new_len, (long)dst_prot);
        if (mp < 0) {
            err = mp;
            goto fail_tmp;
        }
    }
    long mv = sc6(SYS_mremap, tmp, (long)new_len, (long)new_len,
                  (long)(MREMAP_MAYMOVE | MREMAP_FIXED), (long)dst, 0);
    if (mv != (long)dst) {
        err = (mv < 0) ? mv : -ENOMEM;
        goto fail_tmp;
    }

    free_va_consume_locked(dst, new_len);
    release_guest_range_locked(dst, new_len, 0,
                               old_tracked ? (struct KernelUnmapList *)0 : unmaps);
    if (keep_flags != 0 || old_hold_id != 0) {
        tracked_va_add_locked(dst, new_len, keep_flags, old_hold_id);
    }
    if (old_tracked) {
        unmap_list_set_mremap_locked(unmaps, old_addr, old_len, new_len,
                                     flags | MREMAP_FIXED, dst);
    }
    return (long)dst;

fail_tmp:
    sc2(SYS_munmap, tmp, (long)new_len);
fail_dst:
    if (allocated_dst) {
        sc2(SYS_munmap, (long)dst, (long)new_len);
        free_va_record_locked(dst, new_len);
    }
    return err;
}

/* If a Fast-SVC-patched guest [vdso] is moved via mremap() away from its original fixed address
 * directly below SIGRET_STUB_VA, restore its 3 clock `svc #0` instructions in the moved private
 * mapping so clock calls remain valid at any destination VA (e.g. >128 MiB from SIGRET_STUB_VA)
 * and MADV_DONTNEED retains the unpatched pages via VA_FLAG_FILE_ANON | VA_FLAG_VDSO. */
static void unpatch_moved_vdso_locked(uint64_t old_addr, uint64_t dst, uint64_t new_len,
                                      int dontunmap) {
    if (!g_vdso_patched || old_addr != g_vdso_orig_base || dst == old_addr ||
        new_len < g_vdso_orig_len) {
        return;
    }
    if (sc3(SYS_mprotect, (long)dst, (long)g_vdso_orig_len, PROT_READ | PROT_WRITE) == 0) {
        for (uint32_t i = 0; i < 3u; i++) {
            uint64_t site_off = (uint64_t)g_vdso_clock_offs[i] + 4ULL;
            if (site_off + 4ULL <= g_vdso_orig_len) {
                *(uint32_t *)(uintptr_t)(dst + site_off) = INSN_SVC0;
            }
        }
        clear_icache(dst, g_vdso_orig_len);
        (void)sc3(SYS_mprotect, (long)dst, (long)g_vdso_orig_len, PROT_READ | PROT_EXEC);
        tracked_va_add_locked(dst, new_len, VA_FLAG_FILE_ANON | VA_FLAG_VDSO, 0);
    }
    if (!dontunmap) {
        g_vdso_patched = 0u;
    }
}

/* ---- Helper-local mremap ---- */
static long handle_mremap(struct ThreadCtx *tctx, uint64_t old_addr, uint64_t old_size,
                          uint64_t new_size, uint64_t flags, uint64_t new_addr,
                          struct KernelUnmapList *unmaps) {
    if (!is_page_aligned(old_addr)) return -EINVAL;
    if (old_size >= NATIVE_GUEST_VA_LIMIT) return -EFAULT;
    uint64_t old_len = page_up(old_size);
    if (!in_guest_va(old_addr, old_len)) return -EFAULT;
    if (new_size == 0) return -EINVAL;
    uint64_t new_len = page_up_guest_len(new_size);
    if (new_len == 0) return -ENOMEM;
    if ((flags & MREMAP_DONTUNMAP) != 0 && (flags & MREMAP_MAYMOVE) == 0) {
        return -EINVAL;
    }

    /* mremap(old_addr, 0, new_size, MREMAP_MAYMOVE|MREMAP_FIXED) duplicates a MAP_SHARED VMA
     * at old_addr; probe at least one host page so protected/shared/pinned checks still apply. */
    uint64_t check_len = (old_len == 0) ? g_page_size : old_len;
    lock_acquire(&g_mem_lock);
    if (overlaps_protected_va_locked(old_addr, check_len)) {
        lock_release(&g_mem_lock);
        return -EINVAL;
    }
    int old_shared = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_SHARED);
    int old_pinned = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_PINNED);
    int old_tracked = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_TRACKED);
    int old_no_write = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_NO_WRITE);
    int old_no_exec = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_NO_EXEC);
    int old_file_anon = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_FILE_ANON);
    int old_dontexpand = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_DONTEXPAND);
    int old_vdso = tracked_va_has_flag_locked(old_addr, check_len, VA_FLAG_VDSO);
    if (old_dontexpand && old_len > 0 && new_len > old_len) {
        lock_release(&g_mem_lock);
        return -EFAULT;
    }
    uint64_t old_hold_id = tracked_va_hold_id_locked(old_addr, check_len);
    uint32_t keep_flags = (old_shared ? VA_FLAG_SHARED : 0u) |
                          (old_tracked ? VA_FLAG_TRACKED : 0u) |
                          (old_pinned ? VA_FLAG_PINNED : 0u) |
                          (old_no_write ? VA_FLAG_NO_WRITE : 0u) |
                          (old_no_exec ? VA_FLAG_NO_EXEC : 0u) |
                          (old_file_anon ? VA_FLAG_FILE_ANON : 0u) |
                          (old_dontexpand ? VA_FLAG_DONTEXPAND : 0u) |
                          (old_vdso ? VA_FLAG_VDSO : 0u);

    if ((flags & MREMAP_DONTUNMAP) != 0 && old_file_anon) {
        long r = mremap_file_anon_dontunmap_locked(tctx, old_addr, old_len, new_len, flags,
                                                   new_addr, old_pinned, old_tracked, keep_flags,
                                                   old_hold_id, unmaps);
        if (r >= 0 && old_vdso) {
            unpatch_moved_vdso_locked(old_addr, (uint64_t)r, new_len, 1);
        }
        lock_release(&g_mem_lock);
        return r;
    }

    if (flags & MREMAP_FIXED) {
        if (!is_page_aligned(new_addr)) {
            lock_release(&g_mem_lock);
            return -EINVAL;
        }
        if (!in_guest_va(new_addr, new_len) || overlaps_protected_va_locked(new_addr, new_len)) {
            lock_release(&g_mem_lock);
            return -ENOMEM;
        }
        if (old_pinned && new_addr != old_addr) {
            lock_release(&g_mem_lock);
            return -EINVAL;
        }
        long r = sc6(SYS_mremap, (long)old_addr, (long)old_size, (long)new_size,
                     (long)flags, (long)new_addr, 0);
        if (r >= 0) {
            /* Clear destination and install new_addr with old_hold_id BEFORE releasing old_addr
             * so old_hold_id is never transiently absent from g_tracked_vas. */
            release_guest_range_locked(new_addr, new_len, 0,
                                       old_tracked ? (struct KernelUnmapList *)0 : unmaps);
            if (keep_flags != 0 || old_hold_id != 0) {
                tracked_va_add_locked(new_addr, new_len, keep_flags, old_hold_id);
            }
            if ((flags & MREMAP_DONTUNMAP) == 0 && old_len > 0) {
                release_guest_range_locked(old_addr, old_len, 1,
                                           old_tracked ? (struct KernelUnmapList *)0 : unmaps);
            }
            if (old_tracked) {
                unmap_list_set_mremap_locked(unmaps, old_addr, old_len, new_len, flags, (uint64_t)r);
            }
            if (old_vdso) {
                unpatch_moved_vdso_locked(old_addr, (uint64_t)r, new_len,
                                          (flags & MREMAP_DONTUNMAP) != 0);
            }
        } else if (r == -EFAULT && old_len > new_len && (flags & MREMAP_DONTUNMAP) == 0 &&
                   (new_addr + new_len <= old_addr || old_addr + old_len <= new_addr)) {
            /* Appine advertises Linux 6.12 (<= 6.16), where a failing MREMAP_FIXED shrink across
             * multiple VMAs unmaps both the shrunk source tail and the destination range before
             * returning -EFAULT (changed in Linux 6.17 commit a85dc37186a5). Mirror the 6.12
             * unmaps so guests checking uname <= 6.16 see consistent semantics on 6.17+/7.x hosts. */
            sc2(SYS_munmap, (long)(old_addr + new_len), (long)(old_len - new_len));
            release_guest_range_locked(old_addr + new_len, old_len - new_len, 1, unmaps);
            sc2(SYS_munmap, (long)new_addr, (long)new_len);
            release_guest_range_locked(new_addr, new_len, 1, unmaps);
        }
        lock_release(&g_mem_lock);
        return r;
    }

    /* Try in-place ONLY after verifying [old_addr, old_addr + new_len) stays strictly
     * inside guest VA and avoids protected regions. */
    long r = -ENOMEM;
    if ((flags & MREMAP_DONTUNMAP) == 0 &&
        in_guest_va(old_addr, new_len) &&
        !overlaps_protected_va_locked(old_addr, new_len)) {
        r = sc6(SYS_mremap, (long)old_addr, (long)old_size, (long)new_size,
                (long)(flags & ~(uint64_t)MREMAP_MAYMOVE), 0, 0);
        if (r >= 0) {
            if (in_guest_va((uint64_t)r, new_len)) {
                if (old_len > 0 && new_len < old_len) {
                    release_guest_range_locked(old_addr + new_len, old_len - new_len, 1, unmaps);
                } else if (old_len > 0 && new_len > old_len) {
                    if (keep_flags != 0 || old_hold_id != 0) {
                        tracked_va_add_locked(old_addr + old_len, new_len - old_len,
                                              keep_flags, old_hold_id);
                    }
                    if (old_tracked) {
                        unmap_list_set_mremap_locked(unmaps, old_addr, old_len, new_len,
                                                     0, old_addr);
                    }
                }
                lock_release(&g_mem_lock);
                return r;
            }
            /* Defensive: never return an out-of-window address */
            r = -ENOMEM;
        } else if (r == -EFAULT) {
            lock_release(&g_mem_lock);
            return r;
        }
    }
    if ((flags & MREMAP_MAYMOVE) == 0) {
        lock_release(&g_mem_lock);
        return r;
    }
    if (old_pinned) {
        lock_release(&g_mem_lock);
        return -EINVAL;
    }
    /* Non-MREMAP_FIXED MREMAP_DONTUNMAP must fail with -EFAULT when [old_addr, old_addr+old_len)
     * spans a gap or multiple VMAs. Linux 6.17+/7.x permits multi-VMA moves when MREMAP_FIXED is
     * present, so validate single-VMA coverage before synthesizing MREMAP_FIXED into `dst`. */
    if ((flags & MREMAP_DONTUNMAP) != 0 && old_len > 0 &&
        !range_in_single_vma_locked(old_addr, old_addr + old_len)) {
        lock_release(&g_mem_lock);
        return -EFAULT;
    }

    /* Reserve a destination VA strictly below 256 GiB, then MREMAP_FIXED into it */
    long dst = map_guest_region_locked(0, new_len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (dst < 0) {
        lock_release(&g_mem_lock);
        return dst;
    }
    r = sc6(SYS_mremap, (long)old_addr, (long)old_size, (long)new_size,
            (long)(flags | MREMAP_FIXED), dst, 0);
    if (r < 0) {
        sc2(SYS_munmap, dst, (long)new_len);
        free_va_record_locked((uint64_t)dst, new_len);
    } else {
        /* Install dst with old_hold_id BEFORE releasing old_addr so old_hold_id stays pinned. */
        if (keep_flags != 0 || old_hold_id != 0) {
            tracked_va_add_locked((uint64_t)dst, new_len, keep_flags, old_hold_id);
        }
        if ((flags & MREMAP_DONTUNMAP) == 0 && old_len > 0) {
            release_guest_range_locked(old_addr, old_len, 1,
                                       old_tracked ? (struct KernelUnmapList *)0 : unmaps);
        }
        if (old_tracked) {
            unmap_list_set_mremap_locked(unmaps, old_addr, old_len, new_len,
                                         flags | MREMAP_FIXED, (uint64_t)dst);
        }
        if (old_vdso) {
            unpatch_moved_vdso_locked(old_addr, (uint64_t)dst, new_len,
                                      (flags & MREMAP_DONTUNMAP) != 0);
        }
    }
    lock_release(&g_mem_lock);
    return r;
}

/* Validates a guest-aligned memory range `[addr, page_up(len))` < 256 GiB and checks that it
 * does not overlap helper-protected VAs (`SIGRET_STUB_VA` / Fast-SVC islands).
 * Returns: 1 if `len == 0` (caller returns 0 immediately), 0 on valid non-empty range (`*alen_out`
 * set), or negative `-errno` (`-EINVAL`, `-ENOMEM`, or `protected_err`). */
static long validate_guest_mem_range(uint64_t addr, uint64_t len, long protected_err,
                                     uint64_t *alen_out) {
    if (!is_page_aligned(addr)) {
        return -EINVAL;
    }
    if (len == 0) {
        return 1;
    }
    uint64_t alen = page_up_guest_len(len);
    if (alen == 0 || !in_guest_va(addr, alen)) {
        return -ENOMEM;
    }
    lock_acquire(&g_mem_lock);
    int prot_overlap = overlaps_protected_va_locked(addr, alen);
    lock_release(&g_mem_lock);
    if (prot_overlap) {
        return protected_err;
    }
    *alen_out = alen;
    return 0;
}

static long handle_msync(uint64_t addr, uint64_t len, uint64_t flags) {
    if ((flags & ~(MS_ASYNC | MS_INVALIDATE | MS_SYNC)) != 0 ||
        ((flags & MS_ASYNC) != 0 && (flags & MS_SYNC) != 0)) {
        return -EINVAL;
    }
    uint64_t alen = 0;
    long v = validate_guest_mem_range(addr, len, -ENOMEM, &alen);
    if (v != 0) {
        return (v > 0) ? 0 : v;
    }
    return sc3(SYS_msync, (long)addr, (long)alen, (long)flags);
}

static long handle_mincore(uint64_t addr, uint64_t len, uint64_t vec) {
    uint64_t alen = 0;
    long v = validate_guest_mem_range(addr, len, -ENOMEM, &alen);
    if (v != 0) {
        return (v > 0) ? 0 : v;
    }
    uint64_t pages = alen / g_page_size;
    if (!in_guest_va(vec, pages)) {
        return -EFAULT;
    }
    return sc3(SYS_mincore, (long)addr, (long)len, (long)vec);
}

/* MADV_REMOVE only mutates writable MAP_SHARED file mappings, which already hold
 * OvlWritableMapHold in core/kernel for their entire lifetime (bypassing OverlayStatCache
 * and invalidating on unmap), so executing madvise locally preserves host hole-punching. */
static long handle_madvise(uint64_t addr, uint64_t len, uint64_t advice) {
    if (!is_page_aligned(addr)) {
        return -EINVAL;
    }
    if ((int64_t)len < 0) {
        return -EINVAL;
    }
    uint64_t raw_alen = page_up(len);
    if (raw_alen < len || addr + raw_alen < addr) {
        return -EINVAL;
    }
    if (advice == 100ULL /* MADV_HWPOISON */) {
        return -EINVAL;
    }
    uint64_t alen = 0;
    long v = validate_guest_mem_range(addr, len, -EINVAL, &alen);
    if (v != 0) {
        return (v > 0) ? 0 : v;
    }
    if (advice == MADV_DONTNEED) {
        lock_acquire(&g_mem_lock);
        int anon_vdso = tracked_va_has_flag_locked(addr, alen, VA_FLAG_VDSO) &&
                        tracked_va_has_flag_locked(addr, alen, VA_FLAG_FILE_ANON);
        lock_release(&g_mem_lock);
        if (anon_vdso) {
            return 0;
        }
    }
    return sc3(SYS_madvise, (long)addr, (long)alen, (long)advice);
}

enum LocalSyscallResult {
    LOCAL_SC_NOT_HANDLED = 0, /* caller must send RPC_SYSCALL */
    LOCAL_SC_DONE = 1,        /* *ret_out holds guest x0; unmaps may hold kernel notifications */
    LOCAL_SC_EINTR = 2,       /* interrupted inside host syscall -> run RPC_KICK (*kick_restart_out) */
    LOCAL_SC_PRE_KICK = 3,    /* kicked before host syscall ran -> drain kick at pc - 4 and retry */
    LOCAL_SC_TIMED_FUTEX = 4, /* timed local FUTEX_WAIT: preserve deadline across SIGSTOP/freeze */
};

static long handle_mseal(uint64_t addr, uint64_t len, uint64_t flags) {
    if (!is_page_aligned(addr) || flags != 0) {
        return -EINVAL;
    }
    if (len == 0) {
        return 0;
    }
    uint64_t raw_alen = page_up(len);
    if (raw_alen < len || addr + raw_alen < addr) {
        return -EINVAL;
    }
    uint64_t alen = page_up_guest_len(len);
    if (alen == 0 || !in_guest_va(addr, alen)) {
        return -ENOMEM;
    }
    lock_acquire(&g_mem_lock);
    int prot_ov = overlaps_protected_va_locked(addr, alen);
    lock_release(&g_mem_lock);
    if (prot_ov) {
        return -ENOMEM;
    }
    return sc3(SYS_mseal, (long)addr, (long)alen, (long)flags);
}

/* Hardware-atomic pre-CAS for PI futex lock operations: claims free words directly or sets
 * FUTEX_WAITERS atomically before core/kernel enqueues the waiter, eliminating any race with
 * concurrent guest userspace CAS(tid -> 0) unlocks. */
static enum LocalSyscallResult try_local_pi_futex_pre_cas(struct ThreadCtx *tctx, uint32_t cmd,
                                                          uint64_t a0, uint64_t a1, uint64_t a3,
                                                          uint64_t *ret_out) {
    if (!in_guest_va(a0, 4) || (a0 & 3ULL) != 0 || tctx->guest_tid <= 0) {
        return LOCAL_SC_NOT_HANDLED;
    }
    if (cmd != FUTEX_LOCK_PI2 && (a1 & (uint64_t)FUTEX_CLOCK_REALTIME) != 0) {
        return LOCAL_SC_NOT_HANDLED;
    }
    if (cmd != FUTEX_TRYLOCK_PI && a3 != 0) {
        struct k_timespec ts;
        if (!in_guest_va(a3, sizeof(ts)) ||
            safe_copy_from_guest(tctx, &ts, (const void *)(uintptr_t)a3, sizeof(ts)) != 0 ||
            ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL) {
            return LOCAL_SC_NOT_HANDLED;
        }
    }
    uint32_t me = (uint32_t)tctx->guest_tid;
    uint32_t cur = 0;
    uint32_t *wptr = (uint32_t *)(uintptr_t)a0;
    if (safe_load_u32_guest(tctx, wptr, &cur) != 0) {
        return LOCAL_SC_NOT_HANDLED;
    }
    for (;;) {
        uint32_t owner = cur & FUTEX_TID_MASK;
        if (owner == me) {
            *ret_out = (uint64_t)(-EDEADLK);
            return LOCAL_SC_DONE;
        }
        if (owner == 0) {
            uint32_t desired = (cur & FUTEX_OWNER_DIED) | me;
            long cr = safe_cas_u32_guest(tctx, wptr, &cur, desired);
            if (cr == 0) {
                *ret_out = 0;
                return LOCAL_SC_DONE;
            }
            if (cr < 0) break;
            continue;
        }
        if ((cur & FUTEX_WAITERS) == 0) {
            long cr = safe_cas_u32_guest(tctx, wptr, &cur, cur | FUTEX_WAITERS);
            if (cr == 0 || cr < 0) break;
            continue;
        }
        break;
    }
    return LOCAL_SC_NOT_HANDLED;
}

static enum LocalSyscallResult try_local_futex(struct ThreadCtx *tctx, uint32_t hdr_flags,
                                               int no_local, uint64_t a0, uint64_t a1,
                                               uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
                                               uint64_t *ret_out, uint64_t *kick_restart_out) {
    uint32_t cmd = (uint32_t)a1 & (uint32_t)FUTEX_CMD_MASK;
    if (!no_local &&
        (cmd == FUTEX_LOCK_PI || cmd == FUTEX_TRYLOCK_PI || cmd == FUTEX_LOCK_PI2)) {
        return try_local_pi_futex_pre_cas(tctx, cmd, a0, a1, a3, ret_out);
    }
    if (no_local || (hdr_flags & HDR_FLAG_KERNEL_FUTEX) != 0) {
        return LOCAL_SC_NOT_HANDLED;
    }
    /* Delegate PI futexes, unknown commands, invalid realtime flags, and out-of-window addresses
     * to core/kernel so ABI errors and wait queues match Linux 6.12 exactly. */
    int is_simple = (cmd == FUTEX_WAIT || cmd == FUTEX_WAKE || cmd == FUTEX_REQUEUE ||
                     cmd == FUTEX_CMP_REQUEUE || cmd == FUTEX_WAKE_OP ||
                     cmd == FUTEX_WAIT_BITSET || cmd == FUTEX_WAKE_BITSET);
    if (!is_simple || !in_guest_va(a0, 4) || (a0 & 3ULL) != 0) {
        return LOCAL_SC_NOT_HANDLED;
    }
    if ((a1 & (uint64_t)FUTEX_CLOCK_REALTIME) != 0 && cmd != FUTEX_WAIT_BITSET) {
        return LOCAL_SC_NOT_HANDLED;
    }
    if ((hdr_flags & HDR_FLAG_TIME_NS_OFFSETS) != 0 && a3 != 0 &&
        (cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET) &&
        (a1 & (uint64_t)FUTEX_CLOCK_REALTIME) == 0) {
        return LOCAL_SC_NOT_HANDLED;
    }
    if ((cmd == FUTEX_REQUEUE || cmd == FUTEX_CMP_REQUEUE || cmd == FUTEX_WAKE_OP) &&
        (!in_guest_va(a4, 4) || (a4 & 3ULL) != 0)) {
        return LOCAL_SC_NOT_HANDLED;
    }
    if (cmd == FUTEX_WAKE_OP) {
        uint32_t wop = ((uint32_t)a5 >> 28) & 7u;
        uint32_t wcmp = ((uint32_t)a5 >> 24) & 15u;
        if (wop > 4u || wcmp > 5u) {
            return LOCAL_SC_NOT_HANDLED;
        }
    }
    int can_block = (cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET);
    if (can_block && a3 != 0 && !in_guest_va(a3, 16)) {
        return LOCAL_SC_NOT_HANDLED;
    }
    if (cmd == FUTEX_WAIT && a3 != 0) {
        return LOCAL_SC_TIMED_FUTEX;
    }
    long r;
    if (can_block) {
        r = interruptible_syscall6(tctx, SYS_futex, (long)a0, (long)a1, (long)a2,
                                   (long)a3, (long)a4, (long)a5);
        if (r == LOCAL_SC_KICKED) {
            return LOCAL_SC_PRE_KICK;
        }
    } else {
        r = sc6(SYS_futex, (long)a0, (long)a1, (long)a2, (long)a3, (long)a4, (long)a5);
    }
    *ret_out = (uint64_t)r;
    if (r == -EINTR) {
        /* Only untimed FUTEX_WAIT / FUTEX_WAIT_BITSET are ERESTARTSYS-eligible; timed waits
         * return -EINTR even when the caught signal has SA_RESTART. */
        if (a3 == 0 && (cmd == FUTEX_WAIT || cmd == FUTEX_WAIT_BITSET)) {
            *kick_restart_out = 1;
        }
        return LOCAL_SC_EINTR;
    }
    return LOCAL_SC_DONE;
}

/* ---- Unified helper-local fast syscall dispatcher (zero cross-process RPC) ---- */
static enum LocalSyscallResult try_local_syscall(struct ThreadCtx *tctx, uint64_t nr,
                                                 uint64_t a0, uint64_t a1, uint64_t a2,
                                                 uint64_t a3, uint64_t a4, uint64_t a5,
                                                 uint64_t *ret_out, uint64_t *kick_restart_out,
                                                 struct KernelUnmapList *unmaps) {
    *kick_restart_out = 0;
    unmaps->cnt = 0;
    unmaps->has_mremap = 0;

    uint32_t hdr_flags = __atomic_load_n(&g_shm->hdr.hdr_flags, __ATOMIC_ACQUIRE);
    int no_local = (hdr_flags & HDR_FLAG_NO_LOCAL_SYSCALLS) != 0;

    /* Immutable ID cache (also serves SIGSYS-trapped sites and multi-threaded gettid!) */
    if (!no_local && nr >= SYS_getpid && nr <= SYS_gettid &&
        __atomic_load_n(&g_shm->hdr.id_valid, __ATOMIC_ACQUIRE) != 0) {
        if (nr == SYS_gettid) {
            if (tctx->guest_tid > 0) {
                *ret_out = (uint64_t)(uint32_t)tctx->guest_tid;
                return LOCAL_SC_DONE;
            }
        } else {
            *ret_out = (uint64_t)g_shm->hdr.ids[nr - SYS_getpid];
            return LOCAL_SC_DONE;
        }
    }

    if (nr == SYS_futex) {
        return try_local_futex(tctx, hdr_flags, no_local, a0, a1, a2, a3, a4, a5,
                               ret_out, kick_restart_out);
    }

    if (!no_local && nr == SYS_mmap && (a3 & MAP_ANONYMOUS) != 0) {
        /* Delegate low fixed addresses (< 256 MiB), MAP_LOCKED, or active MCL_FUTURE to
         * core/kernel so vm.mmap_min_addr, CAP_SYS_RAWIO, and RLIMIT_MEMLOCK are enforced. */
        if ((a0 < 0x10000000ULL && (a3 & (MAP_FIXED | MAP_FIXED_NOREPLACE)) != 0) ||
            (a3 & MAP_LOCKED) != 0 || (hdr_flags & HDR_FLAG_MCL_FUTURE) != 0) {
            return LOCAL_SC_NOT_HANDLED;
        }
        if (a1 == 0) {
            *ret_out = (uint64_t)(-EINVAL);
            return LOCAL_SC_DONE;
        }
        uint64_t alen = page_up_guest_len(a1);
        if (alen == 0) {
            *ret_out = (uint64_t)(-ENOMEM);
            return LOCAL_SC_DONE;
        }
        uint32_t mprot = (uint32_t)(a2 & 7ULL);
        if ((hdr_flags & HDR_FLAG_MDWE) != 0 &&
            (mprot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            *ret_out = (uint64_t)(-EACCES);
            return LOCAL_SC_DONE;
        }
        if ((hdr_flags & HDR_FLAG_READ_IMPLIES_EXEC) != 0 && (mprot & PROT_READ) != 0 &&
            !((hdr_flags & HDR_FLAG_MDWE) != 0 && (mprot & PROT_WRITE) != 0)) {
            mprot |= PROT_EXEC;
        }
        lock_acquire(&g_mem_lock);
        long r = map_guest_region_locked(a0, a1, mprot, (uint32_t)a3, -1, 0);
        if (r >= 0) {
            if ((a3 & MAP_FIXED) != 0) {
                release_guest_range_locked((uint64_t)r, alen, 0, unmaps);
            }
            if ((a3 & MAP_SHARED) != 0) {
                tracked_va_add_locked((uint64_t)r, alen, VA_FLAG_SHARED, 0);
            }
        }
        lock_release(&g_mem_lock);
        *ret_out = (uint64_t)r;
        return LOCAL_SC_DONE;
    }

    if (nr == SYS_munmap) {
        uint64_t alen = page_up_guest_len(a1);
        if (!is_page_aligned(a0) || alen == 0 || !in_guest_va(a0, alen)) {
            *ret_out = (uint64_t)(-EINVAL);
            return LOCAL_SC_DONE;
        }
        lock_acquire(&g_mem_lock);
        if (overlaps_protected_va_locked(a0, alen)) {
            lock_release(&g_mem_lock);
            *ret_out = (uint64_t)(-EINVAL);
            return LOCAL_SC_DONE;
        }
        long r = sc2(SYS_munmap, (long)a0, (long)alen);
        if (r == 0) {
            release_guest_range_locked(a0, alen, 1, unmaps);
        }
        lock_release(&g_mem_lock);
        *ret_out = (uint64_t)r;
        return LOCAL_SC_DONE;
    }

    if (nr == SYS_mprotect) {
        *ret_out = (uint64_t)handle_mprotect(tctx, a0, a1, a2);
        return LOCAL_SC_DONE;
    }

    if (nr == SYS_brk) {
        *ret_out = (uint64_t)handle_brk(a0);
        return LOCAL_SC_DONE;
    }

    if (nr == SYS_mremap) {
        *ret_out = (uint64_t)handle_mremap(tctx, a0, a1, a2, a3, a4, unmaps);
        return LOCAL_SC_DONE;
    }

    if (nr == SYS_msync) {
        *ret_out = (uint64_t)handle_msync(a0, a1, a2);
        return LOCAL_SC_DONE;
    }

    if (nr == SYS_mincore) {
        *ret_out = (uint64_t)handle_mincore(a0, a1, a2);
        return LOCAL_SC_DONE;
    }

    if (nr == SYS_madvise) {
        *ret_out = (uint64_t)handle_madvise(a0, a1, a2);
        return LOCAL_SC_DONE;
    }

    if (!no_local && nr == SYS_remap_file_pages) {
        uint64_t alen = 0;
        long v = validate_guest_mem_range(a0, a1, -EINVAL, &alen);
        if (v != 0) {
            *ret_out = (uint64_t)((v > 0) ? 0 : v);
            return LOCAL_SC_DONE;
        }
        *ret_out = (uint64_t)sc6(SYS_remap_file_pages, (long)a0, (long)a1,
                                 (long)a2, (long)a3, (long)a4, 0);
        return LOCAL_SC_DONE;
    }

    if (!no_local && nr == SYS_mseal) {
        *ret_out = (uint64_t)handle_mseal(a0, a1, a2);
        return LOCAL_SC_DONE;
    }

    if (!no_local && (nr == SYS_clock_gettime || nr == SYS_clock_getres)) {
        int32_t clk = (int32_t)a0;
        int wall_clk = (clk == CLOCK_REALTIME || clk == CLOCK_REALTIME_COARSE || clk == CLOCK_TAI);
        int mono_clk = (clk == CLOCK_MONOTONIC || clk == CLOCK_MONOTONIC_RAW ||
                        clk == CLOCK_MONOTONIC_COARSE || clk == CLOCK_BOOTTIME);
        if (!wall_clk && (!mono_clk || (hdr_flags & HDR_FLAG_TIME_NS_OFFSETS) != 0)) {
            return LOCAL_SC_NOT_HANDLED;
        }
        if (a1 != 0 && !in_guest_va(a1, 16)) {
            *ret_out = (uint64_t)(-EFAULT);
            return LOCAL_SC_DONE;
        }
        *ret_out = (uint64_t)sc2((long)nr, (long)a0, (long)a1);
        return LOCAL_SC_DONE;
    }

    if (!no_local && nr == SYS_gettimeofday) {
        if ((a0 != 0 && !in_guest_va(a0, 16)) || (a1 != 0 && !in_guest_va(a1, 8))) {
            *ret_out = (uint64_t)(-EFAULT);
            return LOCAL_SC_DONE;
        }
        *ret_out = (uint64_t)sc2(SYS_gettimeofday, (long)a0, (long)a1);
        return LOCAL_SC_DONE;
    }

    if (!no_local && nr == SYS_sched_yield) {
        *ret_out = (uint64_t)sc1(SYS_sched_yield, 0);
        return LOCAL_SC_DONE;
    }

    /* Execute short relative nanosleep (<= 1 ms, rem == NULL, e.g. Go runtime.usleep) locally
     * via interruptible_syscall6; delegate longer sleeps, non-NULL rem, clock_nanosleep, and
     * time-ns-offset sleeps to core/kernel for exact cgroup-freeze / SIGSTOP / KTIME_MAX parity. */
    if (!no_local && nr == SYS_nanosleep && a1 == 0 &&
        (hdr_flags & HDR_FLAG_TIME_NS_OFFSETS) == 0 &&
        in_guest_va(a0, sizeof(struct k_timespec))) {
        struct k_timespec req;
        if (safe_copy_from_guest(tctx, &req, (const void *)(uintptr_t)a0, sizeof(req)) == 0 &&
            req.tv_sec == 0 && req.tv_nsec >= 0 && req.tv_nsec <= 1000000LL) {
            long r = interruptible_syscall6(tctx, SYS_nanosleep, (long)&req, 0, 0, 0, 0, 0);
            if (r == LOCAL_SC_KICKED) {
                return LOCAL_SC_PRE_KICK;
            }
            *ret_out = (uint64_t)r;
            if (r == -EINTR) {
                return LOCAL_SC_EINTR;
            }
            return LOCAL_SC_DONE;
        }
    }
    if (nr == SYS_nanosleep || nr == SYS_clock_nanosleep) {
        return LOCAL_SC_NOT_HANDLED;
    }

    if (!no_local && nr == SYS_rseq) {
        *ret_out = (uint64_t)(-ENOSYS);
        return LOCAL_SC_DONE;
    }

    if (!no_local && nr == SYS_prctl) {
        if (a0 == PR_SME_GET_VL || a0 == PR_SVE_GET_VL) {
            *ret_out = (uint64_t)sc6(SYS_prctl, (long)a0, (long)a1, (long)a2,
                                     (long)a3, (long)a4, 0);
            return LOCAL_SC_DONE;
        }
        /* Fast-path valid non-empty PR_SET_VMA_ANON_NAME ranges locally; delegate edge/error cases
         * (len == 0, unaligned/out-of-range, invalid name pointer) to core/kernel for exact errno. */
        if (a0 == PR_SET_VMA && a1 == PR_SET_VMA_ANON_NAME) {
            uint64_t alen = 0;
            if (validate_guest_mem_range(a2, a3, -ENOMEM, &alen) == 0) {
                if (a4 == 0) {
                    *ret_out = (uint64_t)sc6(SYS_prctl, (long)a0, (long)a1, (long)a2,
                                             (long)alen, 0, 0);
                    return LOCAL_SC_DONE;
                }
                if (a4 >= NATIVE_GUEST_VA_MIN && a4 < NATIVE_GUEST_VA_LIMIT) {
                    uint8_t name_buf[96];
                    uint64_t rem = NATIVE_GUEST_VA_LIMIT - a4;
                    size_t avail = (rem < sizeof(name_buf)) ? (size_t)rem : sizeof(name_buf);
                    if (safe_copy_cstr_from_guest(tctx, name_buf, a4, avail) >= 0) {
                        *ret_out = (uint64_t)sc6(SYS_prctl, (long)a0, (long)a1, (long)a2,
                                                 (long)alen, (long)name_buf, 0);
                        return LOCAL_SC_DONE;
                    }
                }
            }
        }
    }

    return LOCAL_SC_NOT_HANDLED;
}

/* Side-effect-only RPC releasing completed OvlWritableMapHold ids in core/kernel without
 * entering syscall::dispatch, touching guest regs->x[0], triggering ptrace, or delivering signals. */
static void drain_released_holds(struct ThreadCtx *tctx) {
    if (__atomic_load_n(&g_released_hold_cnt, __ATOMIC_ACQUIRE) == 0) {
        return;
    }
    struct NativeSlot *slot = &g_shm->slots[tctx->slot_idx];
    for (;;) {
        lock_acquire(&g_mem_lock);
        uint64_t hid = pop_released_hold_locked();
        uint64_t seq_tag = (hid != 0) ? alloc_unmap_seq_locked() : 0ULL;
        lock_release(&g_mem_lock);
        if (hid == 0) {
            break;
        }
        slot->op = RPC_RELEASE_HOLD;
        slot->nr = 0;
        clear_slot_inline_io(slot);
        slot->regs_valid = 0;
        slot->aux0 = hid;
        slot->aux1 = seq_tag;
        rpc_exchange(slot, g_spin_short_ticks);
        uint32_t action = slot->action;
        __atomic_store_n(&slot->state, SLOT_IDLE, __ATOMIC_RELEASE);
        if (action == ACT_EXIT_THREAD) {
            uint64_t all_sigs = ~0ULL;
            sc4(SYS_rt_sigprocmask, SIG_SETMASK, (long)&all_sigs, 0, 8);
            exit_thread_releasing_slot(&slot->state);
        }
        if (action == ACT_EXIT_GROUP) {
            __atomic_store_n(&slot->state, SLOT_FREE, __ATOMIC_RELEASE);
            host_exit_group(0);
        }
    }
}

/* Drains a deferred SIGUSR2 that fired before a blocking host syscall executed. Rewinds PC onto
 * the guest `svc #0` / Fast-SVC branch so caught signals resume at the syscall, fatal signals
 * exit immediately, and spurious kicks restore PC so the caller retries the blocking syscall.
 * Returns 1 if control was redirected (signal delivery), 0 to retry the syscall. */
static int drain_pre_syscall_kick(struct ThreadCtx *tctx, struct GuestStartRegs *regs,
                                  int fp_lazy) {
    __atomic_exchange_n(&tctx->pending_kick, 0u, __ATOMIC_ACQ_REL);
    uint64_t saved_pc = regs->pc;
    if (saved_pc >= 4ULL) {
        regs->pc = saved_pc - 4ULL;
    }
    if (handle_rpc_loop_regs(tctx, regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0, 0ULL, fp_lazy)) {
        return 1;
    }
    regs->pc = saved_pc;
    return 0;
}

/* Shared post-dispatch path for Fast-SVC and SIGSYS: notifies kernel of any locally unmapped
 * tracked ranges, falls through to RPC_KICK / RPC_SYSCALL as needed, drains released holds,
 * and drains pending_kick. */
static int finish_syscall_dispatch(struct ThreadCtx *tctx, struct GuestStartRegs *regs,
                                   uint64_t nr, uint64_t a0, uint64_t a1, uint64_t a2,
                                   uint64_t a3, uint64_t a4, uint64_t a5,
                                   enum LocalSyscallResult local, uint64_t local_ret,
                                   uint64_t kick_restart, const struct KernelUnmapList *unmaps,
                                   int fp_lazy) {
    int jumped = 0;
    if (local == LOCAL_SC_DONE) {
        regs->x[0] = local_ret;
        if (unmaps->has_mremap) {
            jumped = handle_rpc_loop_regs(tctx, regs, RPC_MREMAP_NOTIFY, 0,
                                          unmaps->mremap_old_addr, unmaps->mremap_old_len,
                                          unmaps->mremap_new_len, unmaps->mremap_flags,
                                          unmaps->mremap_new_addr, unmaps->mremap_seq,
                                          0, unmaps->mremap_seq_tag, fp_lazy);
            if (!jumped) {
                regs->x[0] = local_ret;
            }
        }
        for (uint32_t i = 0; i < unmaps->cnt && !jumped; i++) {
            jumped = handle_rpc_loop_regs(tctx, regs, RPC_UNMAP_NOTIFY, 0,
                                          unmaps->addr[i], unmaps->len[i],
                                          unmaps->commit_seq[i], 0, 0, 0, 0,
                                          unmaps->seq_tag[i], fp_lazy);
            if (!jumped) {
                regs->x[0] = local_ret;
            }
        }
    } else if (local == LOCAL_SC_EINTR) {
        __atomic_exchange_n(&tctx->pending_kick, 0u, __ATOMIC_ACQ_REL);
        regs->x[0] = local_ret;
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_KICK, nr, a0, a1, a2, a3, a4, a5,
                                      kick_restart, 0ULL, fp_lazy);
    } else {
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_SYSCALL, nr, a0, a1, a2, a3, a4, a5, 0,
                                      0ULL, fp_lazy);
    }

    drain_released_holds(tctx);

    if (!jumped && __atomic_exchange_n(&tctx->pending_kick, 0u, __ATOMIC_ACQ_REL) != 0) {
        jumped = handle_rpc_loop_regs(tctx, regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0, 0ULL, fp_lazy);
    }
    return jumped;
}

/* Executes timed local FUTEX_WAIT while preserving the remaining monotonic deadline across
 * SIGSTOP/SIGCONT and cgroup freeze (Linux ERESTART_RESTARTBLOCK semantics), while returning
 * -EINTR whenever a caught signal handler runs (even with SA_RESTART). */
static int handle_local_timed_futex_wait(struct ThreadCtx *tctx, struct GuestStartRegs *regs,
                                         uint64_t a0, uint64_t a1, uint64_t a2,
                                         uint64_t a3, uint64_t a4, uint64_t a5,
                                         int fp_lazy) {
    struct k_timespec req, now, dl, rem;
    if (safe_copy_from_guest(tctx, &req, (const void *)(uintptr_t)a3, sizeof(req)) != 0) {
        regs->x[0] = (uint64_t)(-EFAULT);
        return 0;
    }
    if (req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1000000000LL) {
        regs->x[0] = (uint64_t)(-EINVAL);
        return 0;
    }
    sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&now);
    const int64_t MAX_SEC = (1LL << 58);
    if (req.tv_sec > MAX_SEC || now.tv_sec > MAX_SEC - req.tv_sec) {
        dl.tv_sec = MAX_SEC;
        dl.tv_nsec = 0;
    } else {
        dl.tv_sec = now.tv_sec + req.tv_sec;
        dl.tv_nsec = now.tv_nsec + req.tv_nsec;
        if (dl.tv_nsec >= 1000000000LL) {
            dl.tv_sec += 1;
            dl.tv_nsec -= 1000000000LL;
        }
    }
    rem = req;
    for (;;) {
        long r = interruptible_syscall6(tctx, SYS_futex, (long)a0, (long)a1, (long)a2,
                                        (long)&rem, (long)a4, (long)a5);
        if (r == LOCAL_SC_KICKED || r == -EINTR) {
            __atomic_exchange_n(&tctx->pending_kick, 0u, __ATOMIC_ACQ_REL);
            regs->x[0] = (uint64_t)(-EINTR);
            if (handle_rpc_loop_regs(tctx, regs, RPC_KICK, SYS_futex, a0, a1, a2, a3, a4, a5,
                                     0, 0ULL, fp_lazy)) {
                return 1;
            }
            sc2(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&now);
            int64_t sec = dl.tv_sec - now.tv_sec;
            int64_t nsec = dl.tv_nsec - now.tv_nsec;
            if (nsec < 0) {
                sec -= 1;
                nsec += 1000000000LL;
            }
            if (sec < 0 || (sec == 0 && nsec <= 0)) {
                regs->x[0] = (uint64_t)(-ETIMEDOUT);
                return 0;
            }
            rem.tv_sec = sec;
            rem.tv_nsec = nsec;
            continue;
        }
        regs->x[0] = (uint64_t)r;
        drain_released_holds(tctx);
        if (__atomic_exchange_n(&tctx->pending_kick, 0u, __ATOMIC_ACQ_REL) != 0) {
            return handle_rpc_loop_regs(tctx, regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0, 0ULL,
                                        fp_lazy);
        }
        return 0;
    }
}

/* ---- C entry called from native_fast_svc_entry in guest_asm.S ---- */
__attribute__((visibility("hidden")))
long fast_svc_dispatch(struct ThreadCtx *tctx, struct FastSvcFrame *frame) {
    struct GuestStartRegs *regs = &frame->regs;
    uint64_t nr = regs->x[8];
    uint64_t a0 = regs->x[0];
    uint64_t a1 = regs->x[1];
    uint64_t a2 = regs->x[2];
    uint64_t a3 = regs->x[3];
    uint64_t a4 = regs->x[4];
    uint64_t a5 = regs->x[5];

    for (;;) {
        uint64_t local_ret = 0;
        uint64_t kick_restart = 0;
        struct KernelUnmapList unmaps;

        enum LocalSyscallResult local = try_local_syscall(tctx, nr, a0, a1, a2, a3, a4, a5,
                                                          &local_ret, &kick_restart, &unmaps);
        if (local == LOCAL_SC_PRE_KICK) {
            if (drain_pre_syscall_kick(tctx, regs, 1)) {
                return 1;
            }
            continue;
        }
        if (local == LOCAL_SC_TIMED_FUTEX) {
            return handle_local_timed_futex_wait(tctx, regs, a0, a1, a2, a3, a4, a5, 1) ? 1L : 0L;
        }
        int jumped = finish_syscall_dispatch(tctx, regs, nr, a0, a1, a2, a3, a4, a5,
                                             local, local_ret, kick_restart, &unmaps, 1);

        /* If a Fast-SVC SYS_munmap unmapped memory overlapping [regs->sp - 160, regs->sp]
         * (e.g. musl __unmapself via generic syscall wrapper, or unmapping a page covering
         * the 128 B red zone + 32 B stub save frame), return via jump_guest_regs instead of
         * writing back into the now-unmapped guest stack frame in .Lfast_ret_normal. */
        if (!jumped && nr == SYS_munmap && regs->x[0] == 0) {
            uint64_t alen = page_up_guest_len(a1);
            if (alen != 0 && in_guest_va(a0, alen)) {
                uint64_t sp_lo = (regs->sp >= 160ULL) ? (regs->sp - 160ULL) : 0ULL;
                uint64_t sp_hi = regs->sp;
                if (ranges_overlap(a0, a0 + alen, sp_lo, sp_hi)) {
                    save_live_fp_state(regs);
                    jumped = 1;
                }
            }
        }
        return jumped;
    }
}

/* ---- SIGSYS handler (fallback for un-rewritten SVC #0, rt_sigreturn, clone) ---- */
static void sigsys_handler(int sig, void *si_ptr, void *uc_ptr) {
    (void)sig;
    (void)si_ptr;
    struct k_ucontext *uc = (struct k_ucontext *)uc_ptr;
    struct ThreadCtx *tctx = current_tctx();

    uint64_t nr = uc->mcontext.regs[8];
    uint64_t a0 = uc->mcontext.regs[0];
    uint64_t a1 = uc->mcontext.regs[1];
    uint64_t a2 = uc->mcontext.regs[2];
    uint64_t a3 = uc->mcontext.regs[3];
    uint64_t a4 = uc->mcontext.regs[4];
    uint64_t a5 = uc->mcontext.regs[5];

    struct GuestStartRegs regs;
    int have_regs = 0;

    for (;;) {
        uint64_t local_ret = 0;
        uint64_t kick_restart = 0;
        struct KernelUnmapList unmaps;
        enum LocalSyscallResult local = try_local_syscall(tctx, nr, a0, a1, a2, a3, a4, a5,
                                                          &local_ret, &kick_restart, &unmaps);
        if (local == LOCAL_SC_PRE_KICK) {
            if (!have_regs) {
                ucontext_to_regs(uc, &regs);
                have_regs = 1;
            }
            if (drain_pre_syscall_kick(tctx, &regs, 0)) {
                regs_to_ucontext(&regs, uc);
                return;
            }
            continue;
        }
        if (local == LOCAL_SC_TIMED_FUTEX) {
            if (!have_regs) {
                ucontext_to_regs(uc, &regs);
            }
            handle_local_timed_futex_wait(tctx, &regs, a0, a1, a2, a3, a4, a5, 0);
            regs_to_ucontext(&regs, uc);
            return;
        }
        if (!have_regs && local == LOCAL_SC_DONE && unmaps.cnt == 0 && !unmaps.has_mremap &&
            __atomic_load_n(&tctx->pending_kick, __ATOMIC_ACQUIRE) == 0) {
            drain_released_holds(tctx);
            if (__atomic_load_n(&tctx->pending_kick, __ATOMIC_ACQUIRE) == 0) {
                uc->mcontext.regs[0] = local_ret;
                return;
            }
        }

        if (!have_regs) {
            ucontext_to_regs(uc, &regs);
        }
        finish_syscall_dispatch(tctx, &regs, nr, a0, a1, a2, a3, a4, a5,
                                local, local_ret, kick_restart, &unmaps, 0);
        regs_to_ucontext(&regs, uc);
        return;
    }
}

static int release_guest_mem_cb(uint64_t start, uint64_t end, uint32_t prot, int is_shared,
                                void *arg) {
    (void)arg;
    if (start >= NATIVE_GUEST_VA_LIMIT) return 1;
    if (end > NATIVE_GUEST_VA_LIMIT) end = NATIVE_GUEST_VA_LIMIT;
    if (is_shared || (prot & PROT_EXEC) != 0 || prot == 0 || end <= start) return 0;
    sc3(SYS_madvise, (long)start, (long)(end - start), MADV_DONTNEED);
    return 0;
}

/* Async-signal-safe self-reap of private non-executable guest memory for process_mrelease(2),
 * avoiding host process_madvise(MADV_DONTNEED) which requires CAP_SYS_NICE. */
static void release_guest_memory_self(void) {
    scan_proc_self_maps(release_guest_mem_cb, (void *)0);
}

/* ---- SIGUSR2 kick handler (asynchronous signals / kill from core/kernel) ---- */
static void sigusr2_handler(int sig, void *si_ptr, void *uc_ptr) {
    (void)sig;
    (void)si_ptr;
    struct k_ucontext *uc = (struct k_ucontext *)uc_ptr;
    struct ThreadCtx *tctx = current_tctx();
    if (g_shm != (struct NativeShm *)0) {
        uint32_t rseq = __atomic_load_n(&g_shm->hdr.release_mem_seq, __ATOMIC_ACQUIRE);
        if ((rseq & 1u) != 0u) {
            release_guest_memory_self();
            if (__atomic_compare_exchange_n(&g_shm->hdr.release_mem_seq, &rseq, rseq + 1u,
                                            0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                sc6(SYS_futex, (long)&g_shm->hdr.release_mem_seq, FUTEX_WAKE, 0x7fffffffL, 0, 0, 0);
            }
            return;
        }
    }
    /* If helper code or an active Fast-SVC island trampoline was running, record pending_kick
     * and return so any blocking host futex/sleep wakes up with EINTR and guest signals are
     * never delivered with trampoline scratch sp/x16/x17/x30. If the thread is inside the
     * pre-svc window of interruptible_syscall6, redirect PC to interruptible_sc_kicked so it
     * never sleeps past this kick. */
    uint64_t pc = uc->mcontext.pc;
    if (pc >= NATIVE_GUEST_VA_LIMIT || pc_in_fast_island(pc)) {
        __atomic_store_n(&tctx->pending_kick, 1u, __ATOMIC_RELEASE);
        if (pc >= (uint64_t)(uintptr_t)interruptible_sc_start &&
            pc <= (uint64_t)(uintptr_t)interruptible_sc_svc) {
            uc->mcontext.pc = (uint64_t)(uintptr_t)interruptible_sc_kicked;
        }
        return;
    }
    struct GuestStartRegs regs;
    ucontext_to_regs(uc, &regs);
    handle_rpc_loop_regs(tctx, &regs, RPC_KICK, 0, 0, 0, 0, 0, 0, 0, 0, 0ULL, 0);
    regs_to_ucontext(&regs, uc);
}

/* ---- Synchronous fault handler (SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP) ---- */
static void fault_handler(int sig, void *si_ptr, void *uc_ptr) {
    struct k_siginfo *si = (struct k_siginfo *)si_ptr;
    struct k_ucontext *uc = (struct k_ucontext *)uc_ptr;
    if (uc->mcontext.pc >= NATIVE_GUEST_VA_LIMIT) {
        if (sig == SIGSEGV || sig == SIGBUS) {
            uint64_t fpc = uc->mcontext.pc;
            if (fpc == (uint64_t)(uintptr_t)fast_vdso_store_ts ||
                fpc == (uint64_t)(uintptr_t)fast_vdso_store_tv ||
                fpc == (uint64_t)(uintptr_t)fast_vdso_store_tz) {
                uc->mcontext.pc = (uint64_t)(uintptr_t)fast_vdso_store_fault;
                return;
            }
            if (fpc == (uint64_t)(uintptr_t)fast_vdso_mt_store_ts ||
                fpc == (uint64_t)(uintptr_t)fast_vdso_mt_store_tv ||
                fpc == (uint64_t)(uintptr_t)fast_vdso_mt_store_tz) {
                uc->mcontext.pc = (uint64_t)(uintptr_t)fast_vdso_mt_store_fault;
                return;
            }
            if (fpc == (uint64_t)(uintptr_t)fast_vdso_mt_probe_sp ||
                fpc == (uint64_t)(uintptr_t)fast_vdso_mt_probe_sp_st) {
                uc->mcontext.pc = (uint64_t)(uintptr_t)fast_vdso_mt_probe_fault;
                return;
            }
            struct ThreadCtx *tctx = current_tctx();
            uint64_t rec = __atomic_load_n(&tctx->fault_recover_pc, __ATOMIC_RELAXED);
            if (rec != 0) {
                __atomic_store_n(&tctx->fault_recover_pc, 0ULL, __ATOMIC_RELAXED);
                uc->mcontext.pc = rec;
                return;
            }
        }
        debug_err("appine_native_guest: fatal host fault inside helper\n");
        host_exit_group(128 + sig);
    }
    struct ThreadCtx *tctx = current_tctx();
    uint64_t esr = ucontext_read_esr(uc);
    struct GuestStartRegs regs;
    ucontext_to_regs(uc, &regs);
    handle_rpc_loop_regs(tctx, &regs, RPC_FAULT, (uint64_t)sig,
                         si->si_addr, (uint64_t)(int64_t)si->si_code, esr, 0, 0, 0, 0, 0ULL, 0);
    regs_to_ucontext(&regs, uc);
}

static void install_signal_handlers(void) {
    /* Reset any handlers installed by /system/bin/linker64 (e.g. debuggerd on SIGABRT or Bionic
     * RT signals, which assume Bionic's TPIDR_EL0) back to SIG_DFL and clear the signal mask. */
    struct k_sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    for (int sig = 1; sig <= 64; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        sc4(SYS_rt_sigaction, sig, (long)&dfl, 0, 8);
    }
    uint64_t zero_mask = 0;
    sc4(SYS_rt_sigprocmask, SIG_SETMASK, (long)&zero_mask, 0, 8);

    /* Auto-reap any host-forked child helpers so we never leave host zombies */
    struct k_sigaction chld;
    memset(&chld, 0, sizeof(chld));
    chld.handler = (void (*)(int, void *, void *))1; /* SIG_IGN */
    chld.flags = SA_NOCLDWAIT;
    sc4(SYS_rt_sigaction, SIGCHLD, (long)&chld, 0, 8);

    struct k_sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER;
    sa.restorer = host_rt_sigreturn;

    /* SIGSYS handler: do NOT block SIGSYS recursively, allow SIGUSR2 to interrupt blocking futex */
    sa.handler = sigsys_handler;
    sa.mask = 0;
    sc4(SYS_rt_sigaction, SIGSYS, (long)&sa, 0, 8);

    /* SIGUSR2 kick handler */
    sa.handler = sigusr2_handler;
    sa.mask = 1ULL << (SIGUSR2 - 1);
    sc4(SYS_rt_sigaction, SIGUSR2, (long)&sa, 0, 8);

    /* Synchronous guest fault handlers: set SA_NODEFER on SIGSEGV/SIGBUS so
     * fault_recover_pc recovery (for example safe_store_u32_guest during ACT_EXIT_THREAD
     * inside fault_handler) traps cleanly instead of being killed by force_sig_fault. */
    sa.handler = fault_handler;
    sa.mask = 0;
    sa.flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER | SA_NODEFER;
    sc4(SYS_rt_sigaction, SIGSEGV, (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGBUS,  (long)&sa, 0, 8);
    sa.flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER;
    sc4(SYS_rt_sigaction, SIGILL,  (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGFPE,  (long)&sa, 0, 8);
    sc4(SYS_rt_sigaction, SIGTRAP, (long)&sa, 0, 8);
}

static long install_seccomp_ip_filter(void) {
    /* 6-instruction BPF filter:
     *   0: A = seccomp_data.arch (offset 4)
     *   1: if A != AUDIT_ARCH_AARCH64 -> jump +2 (TRAP), else +0
     *   2: A = seccomp_data.instruction_pointer_hi32 (offset 12 on LE arm64)
     *   3: if A >= 0x40 -> jump +1 (ALLOW), else +0 (TRAP)
     *   4: return SECCOMP_RET_TRAP
     *   5: return SECCOMP_RET_ALLOW
     */
    struct k_sock_filter filter[6];
    /* BPF_LD | BPF_W | BPF_ABS = 0x20 */
    filter[0].code = 0x20; filter[0].jt = 0; filter[0].jf = 0; filter[0].k = 4;
    /* BPF_JMP | BPF_JEQ | BPF_K = 0x15 */
    filter[1].code = 0x15; filter[1].jt = 0; filter[1].jf = 2; filter[1].k = AUDIT_ARCH_AARCH64;
    /* BPF_LD | BPF_W | BPF_ABS = 0x20 */
    filter[2].code = 0x20; filter[2].jt = 0; filter[2].jf = 0; filter[2].k = 12;
    /* BPF_JMP | BPF_JGE | BPF_K = 0x35 */
    filter[3].code = 0x35; filter[3].jt = 1; filter[3].jf = 0; filter[3].k = NATIVE_GUEST_VA_HI32;
    /* BPF_RET | BPF_K = 0x06 */
    filter[4].code = 0x06; filter[4].jt = 0; filter[4].jf = 0; filter[4].k = SECCOMP_RET_TRAP;
    filter[5].code = 0x06; filter[5].jt = 0; filter[5].jf = 0; filter[5].k = SECCOMP_RET_ALLOW;

    struct k_sock_fprog prog;
    memset(&prog, 0, sizeof(prog));
    prog.len = 6;
    prog.filter = filter;

    long rc = sc6(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0);
    if (rc < 0) return rc;
    return sc3(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, (long)&prog);
}

#define MAX_BOOT_SEGS 64
struct PendingBootSeg {
    uint64_t seg_start;
    uint64_t seg_end;
    uint64_t vaddr;
    uint64_t file_off;
    uint64_t filesz;
    uint32_t prot;
    uint32_t patch_from_pic_hdr;
    int      patch_fd;
};

static __attribute__((noreturn)) void boot_fail(int32_t st, int exit_code) {
    send_ctrl(&st, sizeof(st));
    host_exit_group(exit_code);
}

static int32_t set_vdso_fast_metadata(uint64_t vdso_base, uint64_t vdso_len,
                                      const uint32_t clock_offs[3]) {
    uint64_t ret_pcs[3];
    for (uint32_t i = 0; i < 3u; i++) {
        uint64_t off = clock_offs[i];
        if ((off & 3ULL) != 0 || off + 12ULL > vdso_len) {
            return -EINVAL;
        }
        ret_pcs[i] = vdso_base + off + 8ULL;
    }
    if (g_sigret_mapped) {
        long mp1 = sc3(SYS_mprotect, (long)g_sigret_va, (long)g_page_size,
                       PROT_READ | PROT_WRITE);
        if (mp1 < 0) return (int32_t)mp1;
        memcpy((void *)(uintptr_t)(g_sigret_va + NATIVE_VDSO_RET_PCS_OFF),
               ret_pcs, sizeof(ret_pcs));
        long mp2 = sc3(SYS_mprotect, (long)g_sigret_va, (long)g_page_size,
                       PROT_READ | PROT_EXEC);
        if (mp2 < 0) return (int32_t)mp2;
    }
    g_vdso_orig_base = vdso_base;
    g_vdso_orig_len = vdso_len;
    for (uint32_t i = 0; i < 3u; i++) {
        g_vdso_clock_offs[i] = clock_offs[i];
        g_vdso_ret_pcs[i] = ret_pcs[i];
    }
    g_vdso_patched = 1u;
    return 0;
}

static int32_t map_sigret_stub(void) {
    if (!in_guest_va(g_sigret_va, g_page_size) || !is_page_aligned(g_sigret_va)) {
        return -EINVAL;
    }
    size_t vdso_stubs_len =
        (size_t)(guest_vdso_fast_stubs_end - guest_vdso_fast_stubs_start);
    if (vdso_stubs_len != (NATIVE_VDSO_RET_PCS_OFF - NATIVE_VDSO_STUBS_OFF)) {
        return -EINVAL;
    }
    long stub = sc6(SYS_mmap, (long)g_sigret_va, (long)g_page_size,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (stub != (long)g_sigret_va) {
        return (stub < 0) ? (int32_t)stub : -ENOMEM;
    }
    size_t stub_len = (size_t)(guest_sigret_stub_end - guest_sigret_stub_start);
    memcpy((void *)(uintptr_t)g_sigret_va, guest_sigret_stub_start, stub_len);
    *(uint64_t *)(uintptr_t)(g_sigret_va + NATIVE_FAST_SVC_PTR_OFF) =
        (uint64_t)(uintptr_t)&native_fast_svc_entry;
    *(uint64_t *)(uintptr_t)(g_sigret_va + NATIVE_FAST_VDSO_PTR_OFF) =
        (uint64_t)(uintptr_t)&native_fast_vdso_entry;
    memcpy((void *)(uintptr_t)(g_sigret_va + NATIVE_VDSO_STUBS_OFF),
           guest_vdso_fast_stubs_start, vdso_stubs_len);
    memcpy((void *)(uintptr_t)(g_sigret_va + NATIVE_VDSO_RET_PCS_OFF),
           g_vdso_ret_pcs, sizeof(g_vdso_ret_pcs));
    clear_icache(g_sigret_va, g_page_size);
    long mp = sc3(SYS_mprotect, (long)g_sigret_va, (long)g_page_size, PROT_READ | PROT_EXEC);
    if (mp < 0) {
        return (int32_t)mp;
    }
    g_sigret_mapped = 1u;
    return 0;
}

static int32_t map_vvar_region(uint64_t base, uint64_t len) {
    if (!in_guest_va(base, len) || !is_page_aligned(base) || !is_page_aligned(len)) {
        return -EINVAL;
    }
    long m = sc6(SYS_mmap, (long)base, (long)len, PROT_READ,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (m != (long)base) {
        return (m < 0) ? (int32_t)m : -ENOMEM;
    }
    tracked_va_add_locked(base, len,
                          VA_FLAG_NO_WRITE | VA_FLAG_NO_EXEC | VA_FLAG_DONTEXPAND, 0);
    return 0;
}

static void fill_boot_hello(struct BootHello *hello, int32_t host_pid, int32_t host_tid,
                            uint64_t hwcap, uint64_t hwcap2, uint64_t host_vdso) {
    memset(hello, 0, sizeof(*hello));
    hello->magic = NATIVE_SHM_MAGIC;
    hello->version = NATIVE_SHM_VERSION;
    hello->host_pid = host_pid;
    hello->host_tid = host_tid;
    hello->hwcap = hwcap;
    hello->hwcap2 = hwcap2;
    hello->host_vdso = host_vdso;
    hello->helper_base = (uint64_t)(uintptr_t)&_start;
}

static int32_t premap_guest_vdso(const struct ZygotePremapReq *req, int vdso_fd) {
    if (g_zygote_vdso_premapped) {
        return 0;
    }
    if (req->vvar_len > 0) {
        int32_t vr = map_vvar_region(req->vvar_base, req->vvar_len);
        if (vr < 0) {
            return vr;
        }
    }
    if (req->vdso_len == 0 || req->vdso_filesz > req->vdso_len ||
        !in_guest_va(req->vdso_base, req->vdso_len) ||
        !is_page_aligned(req->vdso_base) || !is_page_aligned(req->vdso_len)) {
        return -EINVAL;
    }
    if ((req->vdso_flags & ZYGOTE_PREMAP_FLAG_VDSO_PATCHED) != 0) {
        int32_t mr = set_vdso_fast_metadata(req->vdso_base, req->vdso_len, req->vdso_clock_offs);
        if (mr < 0) {
            return mr;
        }
    } else {
        g_vdso_patched = 0u;
    }
    if (!__atomic_load_n(&g_memfd_exec_blocked, __ATOMIC_RELAXED)) {
        long dm = sc6(SYS_mmap, (long)req->vdso_base, (long)req->vdso_len,
                      PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_FIXED, vdso_fd, 0);
        if (dm == (long)req->vdso_base) {
            tracked_va_add_locked(req->vdso_base, req->vdso_len, VA_FLAG_VDSO, 0);
            g_zygote_vdso_premapped = 1u;
            return 0;
        }
        if (dm == -EACCES || dm == -EPERM) {
            latch_memfd_exec_blocked();
        }
    }
    long am = sc6(SYS_mmap, (long)req->vdso_base, (long)req->vdso_len,
                  PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (am != (long)req->vdso_base) {
        return (am < 0) ? (int32_t)am : -ENOMEM;
    }
    if (req->vdso_filesz > 0) {
        long pr = pread_all(vdso_fd, (uint8_t *)(uintptr_t)req->vdso_base, req->vdso_filesz, 0);
        if (pr < 0) {
            return (int32_t)pr;
        }
    }
    clear_icache(req->vdso_base, req->vdso_len);
    long mp = sc3(SYS_mprotect, (long)req->vdso_base, (long)req->vdso_len, PROT_READ | PROT_EXEC);
    if (mp < 0) {
        return (int32_t)mp;
    }
    tracked_va_add_locked(req->vdso_base, req->vdso_len, VA_FLAG_FILE_ANON | VA_FLAG_VDSO, 0);
    g_zygote_vdso_premapped = 1u;
    return 0;
}

static int try_boot_map_patched_exec(int seg_fd, uint64_t seg_start, uint64_t seg_end,
                                     uint64_t seg_len, uint64_t pic_island_len, uint32_t dprot) {
    if (g_sigret_va != NATIVE_SIGRET_STUB_VA) {
        return 0;
    }
    int mapped = 0;
    uint64_t island_va = 0;
    lock_acquire(&g_mem_lock);
    if (find_free_island_slot_locked() >= 0 &&
        try_map_pic_island_locked(seg_fd, seg_start, seg_len, pic_island_len, &island_va)) {
        long m = sc6(SYS_mmap, (long)seg_start, (long)seg_len, (long)dprot,
                     MAP_PRIVATE | MAP_FIXED, seg_fd, 0);
        if (m == (long)seg_start) {
            publish_fast_island_locked(seg_start, seg_end, island_va, pic_island_len);
            mapped = 1;
        } else {
            sc2(SYS_munmap, (long)island_va, (long)pic_island_len);
            if (m == -EACCES || m == -EPERM) {
                latch_memfd_exec_blocked();
            }
        }
    }
    lock_release(&g_mem_lock);
    return mapped;
}

static int32_t boot_map_seg(const struct BootMsg *msg, int seg_fd, int *need_keep_fd_out,
                            uint64_t *prev_seg_end, uint32_t *prev_seg_prot,
                            struct PendingBootSeg *boot_segs, uint32_t *boot_seg_cnt) {
    *need_keep_fd_out = 0;
    int is_patched_exec = (msg->aux0 & BOOT_MAP_FLAG_PATCHED_EXEC) != 0;
    if ((msg->aux0 & BOOT_GO_FLAG_FAST_SVC) != 0 || is_patched_exec) {
        g_fast_svc_enabled = 1u;
    }
    if (msg->memsz == 0 || msg->memsz >= NATIVE_GUEST_VA_LIMIT ||
        msg->vaddr >= NATIVE_GUEST_VA_LIMIT ||
        msg->memsz > NATIVE_GUEST_VA_LIMIT - msg->vaddr ||
        msg->filesz > msg->memsz) {
        return -ENOMEM;
    }

    uint64_t seg_start = page_down(msg->vaddr);
    uint64_t seg_end = page_up(msg->vaddr + msg->memsz);
    uint64_t seg_len = seg_end - seg_start;
    if (!in_guest_va(seg_start, seg_len)) {
        return -ENOMEM;
    }

    if ((msg->aux0 & BOOT_MAP_FLAG_VVAR) != 0) {
        int32_t vr = map_vvar_region(seg_start, seg_len);
        if (vr < 0) return vr;
        *prev_seg_prot = PROT_READ;
        *prev_seg_end = seg_end;
        return 0;
    }

    if ((msg->aux0 & BOOT_MAP_FLAG_VDSO) != 0) {
        if ((msg->aux0 & BOOT_MAP_FLAG_VDSO_PATCHED) != 0) {
            uint32_t offs[3];
            offs[0] = (uint32_t)(((msg->aux0 >> 16) & 0xffffULL) << 2);
            offs[1] = (uint32_t)(((msg->aux0 >> 32) & 0xffffULL) << 2);
            offs[2] = (uint32_t)(((msg->aux0 >> 48) & 0xffffULL) << 2);
            int32_t mr = set_vdso_fast_metadata(seg_start, seg_len, offs);
            if (mr < 0) {
                return mr;
            }
        } else {
            g_vdso_patched = 0u;
        }
    }

    /* Preserve bytes from a preceding PT_LOAD if two or more segments share a host page. */
    int shares_first = (seg_start < *prev_seg_end && seg_start + g_page_size == *prev_seg_end);

    /* Fast zero-copy direct mmap for isolated read-only / sealed-exec-memfd PT_LOAD segments:
     * shares physical RAM across multi-process binaries (Chromium/VS Code/Firefox) and caches
     * pre-patched ld-musl/ld-linux/static segments instead of duplicating anonymous RAM per
     * process. Falls back cleanly to anonymous pread (+ unpatching for PATCHED_EXEC) if SELinux
     * denies memfd PROT_EXEC or the fixed PIC island offset collides. */
    if ((msg->aux0 & BOOT_MAP_FLAG_DIRECT) != 0 && !shares_first && seg_fd >= 0 &&
        is_page_aligned(msg->vaddr) && is_page_aligned(msg->file_off)) {
        uint32_t dprot = msg->prot & 7u;
        int is_exec_mfd = (msg->aux0 & BOOT_MAP_FLAG_EXEC_MEMFD) != 0;
        int try_direct = !is_exec_mfd || !__atomic_load_n(&g_memfd_exec_blocked, __ATOMIC_RELAXED);
        if (is_patched_exec) {
            uint64_t pic_island_len = msg->aux0 >> 32;
            if (try_direct && is_exec_mfd && msg->file_off == 0 && msg->filesz == seg_len &&
                try_boot_map_patched_exec(seg_fd, seg_start, seg_end, seg_len, pic_island_len,
                                          dprot)) {
                *prev_seg_prot = dprot;
                *prev_seg_end = seg_end;
                return 0;
            }
        } else if (try_direct) {
            long m = sc6(SYS_mmap, (long)seg_start, (long)seg_len, (long)dprot,
                         MAP_PRIVATE | MAP_FIXED, seg_fd, (long)msg->file_off);
            if (m == (long)seg_start) {
                if ((msg->aux0 & BOOT_MAP_FLAG_VDSO) != 0) {
                    tracked_va_add_locked(seg_start, seg_len, VA_FLAG_VDSO, 0);
                }
                *prev_seg_prot = dprot;
                *prev_seg_end = seg_end;
                return 0;
            }
            if (is_exec_mfd && (m == -EACCES || m == -EPERM)) {
                latch_memfd_exec_blocked();
            }
        }
    }

    int32_t st = 0;
    if (shares_first) {
        long mp = sc3(SYS_mprotect, (long)seg_start, (long)g_page_size, PROT_READ | PROT_WRITE);
        if (mp < 0) st = (int32_t)mp;
        if (st == 0 && seg_end > *prev_seg_end) {
            long m = sc6(SYS_mmap, (long)*prev_seg_end, (long)(seg_end - *prev_seg_end),
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            if (m != (long)*prev_seg_end) st = (m < 0) ? (int32_t)m : -ENOMEM;
        }
    } else {
        long m = sc6(SYS_mmap, (long)seg_start, (long)seg_len,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (m != (long)seg_start) st = (m < 0) ? (int32_t)m : -ENOMEM;
    }
    if (st == 0 && msg->filesz > 0) {
        if (seg_fd < 0) {
            st = -EINVAL;
        } else {
            long pr = pread_all(seg_fd, (uint8_t *)msg->vaddr, msg->filesz, msg->file_off);
            if (pr < 0) st = (int32_t)pr;
        }
    }
    if (st != 0) {
        return st;
    }
    if (is_patched_exec) {
        if (shares_first || seg_fd < 0 || msg->vaddr != seg_start ||
            msg->file_off != 0 || msg->filesz != seg_len) {
            return -EINVAL;
        }
        uint32_t site_offs[MAX_PATCH_SITES];
        uint32_t site_cnt = 0;
        if (read_pic_exec_sites_from_memfd(seg_fd, seg_len, site_offs, &site_cnt) != 0) {
            return -EIO;
        }
        restore_svc0_sites(seg_start, site_offs, site_cnt);
    }
    if (msg->filesz > 0) {
        uint32_t bflags = VA_FLAG_FILE_ANON;
        if ((msg->aux0 & BOOT_MAP_FLAG_VDSO) != 0) {
            bflags |= VA_FLAG_VDSO;
        }
        tracked_va_add_locked(seg_start, seg_len, bflags, 0);
    }

    uint32_t prot = msg->prot & 7u;
    uint32_t first_prot = shares_first ? (prot | *prev_seg_prot) : prot;
    if (*boot_seg_cnt < MAX_BOOT_SEGS) {
        struct PendingBootSeg *bs = &boot_segs[(*boot_seg_cnt)++];
        bs->seg_start = seg_start;
        bs->seg_end = seg_end;
        bs->vaddr = msg->vaddr;
        bs->file_off = msg->file_off;
        bs->filesz = msg->filesz;
        bs->prot = prot;
        bs->patch_from_pic_hdr = 0u;
        bs->patch_fd = -1;
        if ((prot & PROT_EXEC) != 0 && msg->filesz > 0 && seg_fd >= 0 &&
            ((msg->aux0 & BOOT_GO_FLAG_FAST_SVC) != 0 || is_patched_exec)) {
            /* Keep segment FD open (owned by guest_bootstrap_and_run's keep_fds[]) until
             * BOOT_CMD_GO runs deferred Fast-SVC patching. */
            bs->patch_fd = seg_fd;
            bs->patch_from_pic_hdr = is_patched_exec ? 1u : 0u;
            *need_keep_fd_out = 1;
        }
    } else {
        /* Fallback if an ELF somehow exceeds MAX_BOOT_SEGS: finalize immediately. */
        if ((first_prot | prot) & PROT_EXEC) {
            clear_icache(seg_start, seg_len);
        }
        if (shares_first) {
            long mp1 = sc3(SYS_mprotect, (long)seg_start, (long)g_page_size, (long)first_prot);
            if (mp1 < 0) st = (int32_t)mp1;
            if (st == 0 && seg_end > *prev_seg_end && prot != (PROT_READ | PROT_WRITE)) {
                long mp2 = sc3(SYS_mprotect, (long)*prev_seg_end,
                               (long)(seg_end - *prev_seg_end), (long)prot);
                if (mp2 < 0) st = (int32_t)mp2;
            }
        } else if (prot != (PROT_READ | PROT_WRITE)) {
            long mp = sc3(SYS_mprotect, (long)seg_start, (long)seg_len, (long)prot);
            if (mp < 0) st = (int32_t)mp;
        }
    }
    *prev_seg_prot = (shares_first && seg_end == *prev_seg_end) ? first_prot : prot;
    *prev_seg_end = seg_end;
    return st;
}

static void boot_finalize_segments(struct PendingBootSeg *boot_segs, uint32_t boot_seg_cnt) {
    /* Run deferred Fast-SVC patching on all queued executable PT_LOAD segments now that every
     * segment, stack, g_sigret_va, and [g_brk_start, g_brk_limit) is mapped/known.
     * Callers close deduplicated FDs in keep_fds[] after this function returns. */
    for (uint32_t i = 0; i < boot_seg_cnt; i++) {
        if (boot_segs[i].patch_fd >= 0) {
            if (g_fast_svc_enabled) {
                if (boot_segs[i].patch_from_pic_hdr) {
                    patch_pic_exec_segment(boot_segs[i].patch_fd,
                                           boot_segs[i].seg_start,
                                           boot_segs[i].seg_end);
                } else {
                    patch_elf_exec_segment(boot_segs[i].patch_fd,
                                           boot_segs[i].vaddr,
                                           boot_segs[i].seg_start,
                                           boot_segs[i].seg_end,
                                           boot_segs[i].file_off,
                                           boot_segs[i].filesz);
                }
            }
            boot_segs[i].patch_fd = -1;
        }
    }

    /* Flush icache and apply exact final permissions across all boot segments (preserving
     * cumulative permissions whenever 2+ PT_LOAD segments share a host page). */
    for (uint32_t i = 0; i < boot_seg_cnt; i++) {
        uint64_t s = boot_segs[i].seg_start;
        uint64_t e = boot_segs[i].seg_end;
        uint32_t p = boot_segs[i].prot;
        uint32_t p_first = p;
        uint32_t p_last = p;
        uint64_t last_pg = e - g_page_size;
        for (uint32_t j = 0; j < boot_seg_cnt; j++) {
            if (boot_segs[j].seg_start <= s && s < boot_segs[j].seg_end) {
                p_first |= boot_segs[j].prot;
            }
            if (boot_segs[j].seg_start <= last_pg && last_pg < boot_segs[j].seg_end) {
                p_last |= boot_segs[j].prot;
            }
        }
        if ((p | p_first | p_last) & PROT_EXEC) {
            clear_icache(s, e - s);
        }
        long mp = 0;
        if (p_first != (PROT_READ | PROT_WRITE)) {
            mp = sc3(SYS_mprotect, (long)s, (long)g_page_size, (long)p_first);
        }
        if (e - s > g_page_size) {
            if (mp == 0 && e - s > 2ULL * g_page_size && p != (PROT_READ | PROT_WRITE)) {
                mp = sc3(SYS_mprotect, (long)(s + g_page_size),
                         (long)(e - s - 2ULL * g_page_size), (long)p);
            }
            if (mp == 0 && p_last != (PROT_READ | PROT_WRITE)) {
                mp = sc3(SYS_mprotect, (long)last_pg, (long)g_page_size, (long)p_last);
            }
        }
        if (mp < 0) {
            boot_fail((int32_t)mp, 125);
        }
    }
}

static int32_t boot_map_stack(const struct BootMsg *m) {
    if (!in_guest_va(m->vaddr, m->memsz)) {
        return -ENOMEM;
    }
    long map_rc = sc6(SYS_mmap, (long)m->vaddr, (long)m->memsz,
                      PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED | MAP_NORESERVE, -1, 0);
    if (map_rc != (long)m->vaddr) {
        return (map_rc < 0) ? (int32_t)map_rc : -ENOMEM;
    }
    if (m->aux1 > 0) {
        /* Inline stack staged by host in g_shm->slots[0].inline_in..inline_out. */
        if (!g_shm ||
            m->aux1 > BOOT_INLINE_STACK_MAX ||
            m->aux0 < m->vaddr ||
            m->aux0 >= m->vaddr + m->memsz ||
            m->aux1 > (m->vaddr + m->memsz) - m->aux0) {
            return -EINVAL;
        }
        memcpy((void *)(uintptr_t)m->aux0, g_shm->slots[0].inline_in, (size_t)m->aux1);
    } else {
        /* Large stack fallback: ACK so host can vm_write before sending BOOT_CMD_GO. */
        int32_t ok = 0;
        if (send_ctrl(&ok, sizeof(ok)) != (long)sizeof(ok)) {
            host_exit_group(123);
        }
    }
    return 0;
}

static int str_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int bounded_str_eq(const char *s, size_t max_len, const char *lit) {
    size_t i = 0;
    while (i < max_len && lit[i] != '\0') {
        if (s[i] != lit[i]) return 0;
        i++;
    }
    return i < max_len && lit[i] == '\0' && s[i] == '\0';
}

#define ELF_PT_LOAD     1u
#define ELF_PT_DYNAMIC  2u
#define ELF_DT_HASH     4ULL
#define ELF_DT_STRTAB   5ULL
#define ELF_DT_SYMTAB   6ULL
#define ELF_DT_STRSZ    10ULL
#define ELF_DT_GNU_HASH 0x6ffffef5ULL
#define ELF_STT_FUNC    2u
#define ELF_STB_GLOBAL  1u
#define ELF_STB_WEAK    2u

struct Elf64_Phdr_Min {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

struct Elf64_Dyn_Min {
    uint64_t d_tag;
    uint64_t d_val;
};

struct Elf64_Sym_Min {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

_Static_assert(sizeof(struct Elf64_Phdr_Min) == 56, "Elf64_Phdr size");
_Static_assert(sizeof(struct Elf64_Dyn_Min) == 16, "Elf64_Dyn size");
_Static_assert(sizeof(struct Elf64_Sym_Min) == 24, "Elf64_Sym size");

/* Computes dynsym count from an ELF64 DT_GNU_HASH table bounded by `load_memsz`. */
static uint32_t vdso_gnu_hash_nsyms(const uint8_t *base, uint64_t gnu_hash_off,
                                    uint64_t load_memsz) {
    if (load_memsz < 16ULL || gnu_hash_off > load_memsz - 16ULL) return 0;
    uint32_t gh[4];
    memcpy(gh, base + gnu_hash_off, sizeof(gh));
    uint64_t nbuckets = gh[0];
    uint64_t symoffset = gh[1];
    uint64_t bloom_size = gh[2];
    if (nbuckets > 1024ULL || bloom_size > 1024ULL) return 0;
    uint64_t buckets_off = gnu_hash_off + 16ULL + bloom_size * 8ULL;
    if (buckets_off > load_memsz || nbuckets * 4ULL > load_memsz - buckets_off) return 0;
    uint64_t chains_off = buckets_off + nbuckets * 4ULL;
    uint32_t last = 0;
    for (uint64_t i = 0; i < nbuckets; i++) {
        uint32_t bval;
        memcpy(&bval, base + buckets_off + i * 4ULL, sizeof(bval));
        if (bval > last) last = bval;
    }
    if (last == 0) return (uint32_t)symoffset;
    if ((uint64_t)last < symoffset) return 0;
    uint64_t pos = chains_off + ((uint64_t)last - symoffset) * 4ULL;
    for (uint32_t steps = 0; steps < 1024u && pos + 4ULL <= load_memsz; steps++, pos += 4ULL) {
        uint32_t cval;
        memcpy(&cval, base + pos, sizeof(cval));
        if ((cval & 1u) != 0u) return last + steps + 1u;
    }
    return 0;
}

/* Smoke-tests resolved host vDSO entry points before publishing them for guest_asm.S. */
static void vdso_smoke_test_and_publish(uint64_t cg_addr, uint64_t gtod_addr) {
    if (cg_addr >= NATIVE_GUEST_VA_LIMIT) {
        typedef long (*vdso_clock_gettime_fn)(int32_t, struct k_timespec *);
        vdso_clock_gettime_fn fn = (vdso_clock_gettime_fn)(uintptr_t)cg_addr;
        struct k_timespec ts_mono = { -1, -1 };
        struct k_timespec ts_real = { -1, -1 };
        if (fn(CLOCK_MONOTONIC, &ts_mono) == 0 &&
            ts_mono.tv_sec >= 0 && ts_mono.tv_nsec >= 0 && ts_mono.tv_nsec < 1000000000LL &&
            fn(CLOCK_REALTIME, &ts_real) == 0 &&
            ts_real.tv_nsec >= 0 && ts_real.tv_nsec < 1000000000LL) {
            g_vdso_clock_gettime = cg_addr;
        }
    }
    if (gtod_addr >= NATIVE_GUEST_VA_LIMIT) {
        typedef long (*vdso_gettimeofday_fn)(struct k_timeval *, struct k_timezone *);
        vdso_gettimeofday_fn fn = (vdso_gettimeofday_fn)(uintptr_t)gtod_addr;
        struct k_timeval tv = { -1, -1 };
        struct k_timezone tz = { 0, 0 };
        if (fn(&tv, &tz) == 0 && tv.tv_usec >= 0 && tv.tv_usec < 1000000LL) {
            g_vdso_gettimeofday = gtod_addr;
        }
    }
}

/* Resolves host kernel vDSO __kernel_clock_gettime and __kernel_gettimeofday once at startup
 * for the single-threaded and multi-threaded [vdso] assembly fast paths in guest_asm.S. Skipped
 * on SME-capable hosts so host svc #0 enforces the Linux streaming-mode (SVCR.SM) syscall ABI. */
static void resolve_host_vdso(uint64_t host_vdso) {
    g_vdso_clock_gettime = 0;
    g_vdso_gettimeofday = 0;
    if (host_vdso == 0 || host_vdso < NATIVE_GUEST_VA_LIMIT || g_has_sme != 0) {
        return;
    }

    const uint8_t *base = (const uint8_t *)(uintptr_t)host_vdso;
    struct Elf64_Ehdr_Min eh;
    memcpy(&eh, base, sizeof(eh));
    if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' ||
        eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F' ||
        eh.e_ident[4] != 2 || eh.e_ident[5] != 1 ||
        eh.e_type != 3 || eh.e_machine != 183 ||
        eh.e_phentsize != sizeof(struct Elf64_Phdr_Min) ||
        eh.e_phnum == 0 || eh.e_phnum > 32 ||
        eh.e_phoff < sizeof(eh) || eh.e_phoff > 4096ULL) {
        return;
    }

    int has_load = 0, has_dyn = 0;
    uint64_t load_vaddr = 0, load_off = 0, load_memsz = 0;
    uint64_t dyn_off = 0, dyn_filesz = 0;
    uint64_t max_vdso = 16ULL * g_page_size;

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        struct Elf64_Phdr_Min ph;
        memcpy(&ph, base + eh.e_phoff + (uint64_t)i * sizeof(ph), sizeof(ph));
        if (ph.p_type == ELF_PT_LOAD && !has_load) {
            has_load = 1;
            load_vaddr = ph.p_vaddr;
            load_off = ph.p_offset;
            load_memsz = ph.p_memsz;
        } else if (ph.p_type == ELF_PT_DYNAMIC && !has_dyn) {
            has_dyn = 1;
            dyn_off = ph.p_offset;
            dyn_filesz = ph.p_filesz;
        }
    }

    if (!has_load || !has_dyn || load_off != 0 ||
        load_memsz < sizeof(eh) || load_memsz > max_vdso ||
        dyn_off >= load_memsz || dyn_filesz < sizeof(struct Elf64_Dyn_Min) ||
        dyn_filesz > load_memsz - dyn_off) {
        return;
    }

    uint64_t off_bias = load_off - load_vaddr;
    int has_strtab = 0, has_symtab = 0, has_hash = 0, has_gnu_hash = 0;
    uint64_t strtab_off = 0, symtab_off = 0, hash_off = 0, gnu_hash_off = 0, strsz = 0;

    for (uint64_t off = 0; off + sizeof(struct Elf64_Dyn_Min) <= dyn_filesz;
         off += sizeof(struct Elf64_Dyn_Min)) {
        struct Elf64_Dyn_Min d;
        memcpy(&d, base + dyn_off + off, sizeof(d));
        if (d.d_tag == 0ULL) break;
        if (d.d_tag == ELF_DT_STRSZ) {
            strsz = d.d_val;
            continue;
        }
        uint64_t v = d.d_val + off_bias;
        if (v >= load_memsz) continue;
        if (d.d_tag == ELF_DT_HASH)          { has_hash = 1; hash_off = v; }
        else if (d.d_tag == ELF_DT_GNU_HASH) { has_gnu_hash = 1; gnu_hash_off = v; }
        else if (d.d_tag == ELF_DT_STRTAB)   { has_strtab = 1; strtab_off = v; }
        else if (d.d_tag == ELF_DT_SYMTAB)   { has_symtab = 1; symtab_off = v; }
    }

    if (!has_strtab || !has_symtab) return;
    uint64_t max_strsz = load_memsz - strtab_off;
    if (strsz == 0 || strsz > max_strsz) strsz = max_strsz;

    uint32_t nsyms = 0;
    if (has_hash && hash_off <= load_memsz - 8ULL) {
        uint32_t hdr[2];
        memcpy(hdr, base + hash_off, sizeof(hdr));
        nsyms = hdr[1];
    } else if (has_gnu_hash) {
        nsyms = vdso_gnu_hash_nsyms(base, gnu_hash_off, load_memsz);
    }

    if (nsyms == 0 || nsyms > 1024u ||
        (uint64_t)nsyms * sizeof(struct Elf64_Sym_Min) > load_memsz - symtab_off) {
        return;
    }

    uint64_t cg_addr = 0, gtod_addr = 0;
    for (uint32_t i = 1; i < nsyms; i++) {
        struct Elf64_Sym_Min sym;
        memcpy(&sym, base + symtab_off + (uint64_t)i * sizeof(sym), sizeof(sym));
        uint32_t st_type = sym.st_info & 0xfu;
        uint32_t st_bind = (sym.st_info >> 4) & 0xfu;
        if (sym.st_shndx == 0u || sym.st_shndx >= 0xff00u ||
            st_type != ELF_STT_FUNC || (st_bind != ELF_STB_GLOBAL && st_bind != ELF_STB_WEAK) ||
            (uint64_t)sym.st_name >= strsz) {
            continue;
        }
        uint64_t fn_off = sym.st_value + off_bias;
        if (fn_off >= load_memsz || (fn_off & 3ULL) != 0 ||
            sym.st_size < 4ULL || sym.st_size > load_memsz - fn_off) {
            continue;
        }
        const char *name = (const char *)(base + strtab_off + sym.st_name);
        size_t rem = (size_t)(strsz - sym.st_name);
        if (cg_addr == 0 && bounded_str_eq(name, rem, "__kernel_clock_gettime")) {
            cg_addr = host_vdso + fn_off;
        } else if (gtod_addr == 0 && bounded_str_eq(name, rem, "__kernel_gettimeofday")) {
            gtod_addr = host_vdso + fn_off;
        }
    }

    vdso_smoke_test_and_publish(cg_addr, gtod_addr);
}

#define BOOT_RUN_FLAG_SKIP_HELLO (1u << 0)
#define BOOT_RUN_FLAG_PRCTL_DONE (1u << 1)
#define BOOT_RUN_FLAG_DEFER_SHM  (1u << 2)

static void map_boot_shm_fd(void) {
    long shm_map = sc6(SYS_mmap, 0, (long)page_up(sizeof(struct NativeShm)),
                       PROT_READ | PROT_WRITE, MAP_SHARED, NATIVE_FD_SHM, 0);
    if (shm_map < 0 || (uint64_t)shm_map < NATIVE_GUEST_VA_LIMIT) {
        debug_err("appine_native_guest: shm mmap failed or below 256 GiB\n");
        host_exit_group(120);
    }
    g_shm = (struct NativeShm *)shm_map;
}

static __attribute__((noreturn)) void guest_bootstrap_and_run(uint64_t hwcap, uint64_t hwcap2,
                                                              uint64_t host_vdso,
                                                              int32_t expected_ppid,
                                                              uint32_t boot_flags) {
    if (!(boot_flags & BOOT_RUN_FLAG_PRCTL_DONE)) {
        /* Die immediately if parent (Appine or Zygote) dies unexpectedly (cleared in forked children). */
        sc6(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0, 0);
        if (expected_ppid > 0 && (int32_t)sc1(SYS_getppid, 0) != expected_ppid) {
            host_exit_group(126);
        }
        /* Allow parent/grandparent Appine process to call process_vm_readv/writev */
        sc6(SYS_prctl, PR_SET_PTRACER, (long)PR_SET_PTRACER_ANY, 0, 0, 0, 0);
    }

    if (!(boot_flags & BOOT_RUN_FLAG_DEFER_SHM)) {
        /* Map shared memory ring (fd 3) above NATIVE_GUEST_VA_LIMIT */
        map_boot_shm_fd();
    } else {
        /* Warm-spare direct handoff: shm_fd arrives in the first BootBatch (BOOT_CMD_ATTACH_SHM). */
        g_shm = (struct NativeShm *)0;
    }

    int32_t host_tid = (int32_t)sc1(SYS_gettid, 0);
    if (!(boot_flags & BOOT_RUN_FLAG_SKIP_HELLO)) {
        /* Direct-spawn path: send BootHello to Appine core/kernel. Prewarmed Zygote children
         * skip this round-trip because Zygote already reported HWCAP/vDSO/helper_base once. */
        struct BootHello hello;
        fill_boot_hello(&hello, (int32_t)sc1(SYS_getpid, 0), host_tid, hwcap, hwcap2, host_vdso);
        if (send_ctrl(&hello, sizeof(hello)) != (long)sizeof(hello)) {
            host_exit_group(121);
        }
    }

    /* Process batched bootstrap commands until BOOT_CMD_GO.
     * Defer Fast-SVC patching and final mprotect until BOOT_CMD_GO so all PT_LOAD segments,
     * stack, g_sigret_va, and g_brk_start..g_brk_limit are established before island placement. */
    uint64_t entry = 0, guest_sp = 0;
    int32_t guest_tid = 0;
    uint64_t prev_seg_end = 0;
    uint32_t prev_seg_prot = 0;
    struct PendingBootSeg boot_segs[MAX_BOOT_SEGS];
    uint32_t boot_seg_cnt = 0;
    int keep_fds[BOOT_BATCH_MAX_FDS];
    uint32_t keep_fd_cnt = 0;

    for (;;) {
        struct BootMsg batch[BOOT_BATCH_MAX_MSGS];
        int rfds[BOOT_BATCH_MAX_FDS];
        uint8_t rfds_kept[BOOT_BATCH_MAX_FDS];
        int nfds = 0;
        long rr = recv_ctrl(batch, sizeof(batch), rfds, (int)BOOT_BATCH_MAX_FDS, &nfds);
        if (rr <= 0 || (rr % (long)sizeof(struct BootMsg)) != 0) {
            for (int k = 0; k < nfds; k++) {
                if (rfds[k] >= 0) sc1(SYS_close, rfds[k]);
            }
            host_exit_group(122);
        }
        uint32_t nmsgs = (uint32_t)(rr / (long)sizeof(struct BootMsg));
        for (int k = 0; k < nfds; k++) {
            rfds_kept[k] = 0u;
        }

        int got_go = 0;
        for (uint32_t mi = 0; mi < nmsgs; mi++) {
            const struct BootMsg *m = &batch[mi];
            if (m->cmd == BOOT_CMD_ATTACH_SHM) {
                if (g_shm != (struct NativeShm *)0 ||
                    m->aux1 == BOOT_FD_NONE || m->aux1 >= (uint64_t)nfds || rfds[m->aux1] < 0) {
                    boot_fail(-EINVAL, 120);
                }
                int shm_fd = rfds[m->aux1];
                if (shm_fd == NATIVE_FD_SHM) {
                    /* Landed directly on fd 3: keep open past end-of-batch fd cleanup. */
                    rfds_kept[m->aux1] = 1u;
                } else if (sc3(SYS_dup3, shm_fd, NATIVE_FD_SHM, 0) < 0) {
                    boot_fail(-EBADF, 120);
                }
                map_boot_shm_fd();
                continue;
            }

            if (m->cmd == BOOT_CMD_MAP_SEG) {
                int seg_fd = -1;
                if (m->aux1 != BOOT_FD_NONE) {
                    if (m->aux1 >= (uint64_t)nfds || rfds[m->aux1] < 0) {
                        boot_fail(-EINVAL, 123);
                    }
                    seg_fd = rfds[m->aux1];
                }
                int need_keep = 0;
                int32_t st = boot_map_seg(m, seg_fd, &need_keep, &prev_seg_end, &prev_seg_prot,
                                          boot_segs, &boot_seg_cnt);
                if (st < 0) boot_fail(st, 123);
                if (need_keep && m->aux1 != BOOT_FD_NONE && !rfds_kept[m->aux1]) {
                    if (keep_fd_cnt >= BOOT_BATCH_MAX_FDS) {
                        boot_fail(-EMFILE, 123);
                    }
                    rfds_kept[m->aux1] = 1u;
                    keep_fds[keep_fd_cnt++] = seg_fd;
                }
                continue;
            }

            if (m->cmd == BOOT_CMD_MAP_STACK) {
                int32_t st = boot_map_stack(m);
                if (st < 0) boot_fail(st, 123);
                continue;
            }

            if (m->cmd == BOOT_CMD_GO) {
                entry = m->vaddr;
                guest_sp = m->memsz;
                g_brk_start = page_up(m->file_off);
                g_brk_cur = g_brk_start;
                g_brk_limit = NATIVE_MMAP_FLOOR;
                g_mmap_cursor = (m->filesz != 0) ? m->filesz : NATIVE_MMAP_TOP;
                g_large_mmap_cursor = (g_mmap_cursor < NATIVE_LARGE_CAGE_TOP)
                                          ? g_mmap_cursor
                                          : NATIVE_LARGE_CAGE_TOP;
                guest_tid = (int32_t)m->aux0;
                if (m->aux1 != 0 && m->aux1 != g_sigret_va) {
                    g_sigret_va = m->aux1;
                    g_sigret_mapped = 0u;
                }
                g_fast_svc_enabled = (m->prot & BOOT_GO_FLAG_FAST_SVC) ? 1u : 0u;
                got_go = 1;
                break;
            }

            host_exit_group(124);
        }

        for (int k = 0; k < nfds; k++) {
            if (!rfds_kept[k] && rfds[k] >= 0) {
                sc1(SYS_close, rfds[k]);
            }
        }
        if (got_go) {
            break;
        }
    }

    if (!g_shm) {
        host_exit_group(120);
    }

    /* Map one host-page guest rt_sigreturn stub (< 256 GiB) BEFORE deferred Fast-SVC island
     * placement (already pre-mapped and inherited when forked from --zygote). */
    if (!g_sigret_mapped) {
        int32_t stub_st = map_sigret_stub();
        if (stub_st < 0) {
            boot_fail(stub_st, 125);
        }
    }

    boot_finalize_segments(boot_segs, boot_seg_cnt);
    for (uint32_t i = 0; i < keep_fd_cnt; i++) {
        sc1(SYS_close, keep_fds[i]);
    }

    /* Allocate 256 KiB aligned sigaltstack for thread 0 (already pre-mapped in --zygote). */
    struct ThreadCtx *t0 = alloc_altstack_for_slot(0);
    if (!t0) {
        boot_fail(-ENOMEM, 125);
    }
    t0->guest_tid = guest_tid;
    register_thread_tid(t0, host_tid);
    if (!g_zygote_prewarmed) {
        register_altstack(t0);
    }

    g_shm->slots[0].host_tid = host_tid;
    g_shm->slots[0].guest_tid = guest_tid;
    __atomic_store_n(&g_shm->slots[0].state, SLOT_IDLE, __ATOMIC_RELEASE);

    int32_t go_st = 0;
    if (!g_zygote_prewarmed) {
        install_signal_handlers();
        long sec_rc = install_seccomp_ip_filter();
        if (sec_rc < 0) {
            boot_fail((int32_t)sec_rc, 126);
        }
    }
    if (send_ctrl(&go_st, sizeof(go_st)) != (long)sizeof(go_st)) {
        host_exit_group(126);
    }

    /* Jump into guest ARM64 code natively! */
    enter_guest_initial(entry, guest_sp);
}

static long zygote_clone_child(int *pidfd_out) {
    *pidfd_out = -1;
    long fpid = sc6(SYS_clone, SIGCHLD | CLONE_PIDFD, 0, (long)pidfd_out, 0, 0, 0);
    if (fpid == -EINVAL) {
        *pidfd_out = -1;
        fpid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    }
    return fpid;
}

static int zygote_handle_fork_spare(uint64_t hwcap, uint64_t hwcap2, uint64_t host_vdso) {
    int sp[2] = { -1, -1 };
    long sp_rc = sc4(SYS_socketpair, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, (long)sp);
    if (sp_rc < 0) {
        struct ZygoteResp err_resp = { -1, (int32_t)(-sp_rc) };
        return send_ctrl(&err_resp, sizeof(err_resp)) == (long)sizeof(err_resp);
    }
    int32_t expected_ppid = (int32_t)sc1(SYS_getpid, 0);
    int child_pidfd = -1;
    long fpid = zygote_clone_child(&child_pidfd);
    if (fpid == 0) {
        /* Direct-handoff warm spare: arm PDEATHSIG + PTRACER immediately, replace fd 4
         * with sp[1] (closing --zygote's host ctrl fd and sp[0] so only fds 0..2 and 4
         * stay open), and block directly inside guest_bootstrap_and_run waiting for the
         * single BOOT_CMD_ATTACH_SHM + BootBatch datagram from Appine host. */
        sc6(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0, 0);
        if ((int32_t)sc1(SYS_getppid, 0) != expected_ppid) {
            host_exit_group(126);
        }
        sc6(SYS_prctl, PR_SET_PTRACER, (long)PR_SET_PTRACER_ANY, 0, 0, 0, 0);
        sc1(SYS_close, sp[0]);
        if (sp[1] != NATIVE_FD_CTRL) {
            if (sc3(SYS_dup3, sp[1], NATIVE_FD_CTRL, 0) < 0) {
                host_exit_group(126);
            }
            sc1(SYS_close, sp[1]);
        }
        uint32_t flags = BOOT_RUN_FLAG_PRCTL_DONE | BOOT_RUN_FLAG_DEFER_SHM |
                         (g_zygote_vdso_premapped ? BOOT_RUN_FLAG_SKIP_HELLO : 0u);
        guest_bootstrap_and_run(hwcap, hwcap2, host_vdso, expected_ppid, flags);
    }

    sc1(SYS_close, sp[1]);
    struct ZygoteResp resp;
    int out_fds[2];
    int out_nfds = 0;
    if (fpid > 0) {
        resp.child_pid = (int32_t)fpid;
        resp.err = 0;
        out_fds[out_nfds++] = sp[0];
        if (child_pidfd >= 0) {
            out_fds[out_nfds++] = child_pidfd;
        }
    } else {
        resp.child_pid = -1;
        resp.err = (int32_t)(-fpid);
        if (child_pidfd >= 0) {
            sc1(SYS_close, child_pidfd);
            child_pidfd = -1;
        }
    }
    long sr = send_fds_on_sock(NATIVE_FD_CTRL, &resp, sizeof(resp),
                               out_fds, out_nfds, MSG_NOSIGNAL);
    sc1(SYS_close, sp[0]);
    if (child_pidfd >= 0) {
        sc1(SYS_close, child_pidfd);
    }
    return sr == (long)sizeof(resp);
}

/* Single-threaded pre-forked Zygote loop: pre-maps immutable guest infrastructure once and
 * forks fresh helpers (either synchronously via ZYGOTE_CMD_SPAWN or asynchronously as a
 * direct-handoff warm spare via ZYGOTE_CMD_FORK_SPARE) without paying execve() or linker64. */
static __attribute__((noreturn)) void zygote_loop(uint64_t hwcap, uint64_t hwcap2,
                                                  uint64_t host_vdso) {
    /* Close fd 3 in case /system/bin/linker64 opened its APK ZipArchiveCache fd there. */
    sc1(SYS_close, NATIVE_FD_SHM);
    sc6(SYS_prctl, PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0, 0);

    /* Pre-map SIGRET_STUB_VA, slot 0's 256 KiB altstack, signal handlers, and the IP-filtered
     * seccomp-bpf program once so every forked helper inherits them via copy-on-write / kernel
     * refcounting with zero per-exec BPF validation, syscalls, or I-cache flushes.
     * install_signal_handlers() also clears any linker64 signal mask and sets SIGCHLD=SA_NOCLDWAIT. */
    if (map_sigret_stub() != 0) {
        host_exit_group(125);
    }
    struct ThreadCtx *t0 = alloc_altstack_for_slot(0);
    if (!t0) {
        host_exit_group(125);
    }
    register_altstack(t0);
    install_signal_handlers();
    if (install_seccomp_ip_filter() < 0) {
        host_exit_group(126);
    }
    g_zygote_prewarmed = 1u;

    for (;;) {
        union {
            struct ZygoteReq req;
            struct ZygotePremapReq premap;
        } u;
        int rfds[2] = { -1, -1 };
        int nfds = 0;
        long rr = recv_ctrl(&u, sizeof(u), rfds, 2, &nfds);
        if (rr <= 0) {
            if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
            if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
            host_exit_group(0);
        }

        if (rr == (long)sizeof(struct ZygotePremapReq) &&
            u.premap.magic == ZYGOTE_MAGIC &&
            u.premap.cmd == ZYGOTE_CMD_PREMAP_VDSO) {
            if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
            int32_t rc = -EINVAL;
            if (nfds == 1 && rfds[0] >= 0) {
                rc = premap_guest_vdso(&u.premap, rfds[0]);
            }
            if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
            struct ZygotePremapResp resp;
            memset(&resp, 0, sizeof(resp));
            resp.err = (rc < 0) ? (int32_t)(-rc) : 0;
            resp.memfd_exec_blocked = __atomic_load_n(&g_memfd_exec_blocked, __ATOMIC_RELAXED);
            fill_boot_hello(&resp.hello, 0, 0, hwcap, hwcap2, host_vdso);
            if (send_ctrl(&resp, sizeof(resp)) != (long)sizeof(resp)) {
                host_exit_group(0);
            }
            continue;
        }

        if (rr == (long)sizeof(struct ZygoteReq) &&
            u.req.magic == ZYGOTE_MAGIC &&
            u.req.cmd == ZYGOTE_CMD_FORK_SPARE) {
            if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
            if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
            if (!zygote_handle_fork_spare(hwcap, hwcap2, host_vdso)) {
                host_exit_group(0);
            }
            continue;
        }

        if (rr != (long)sizeof(struct ZygoteReq) || u.req.magic != ZYGOTE_MAGIC ||
            u.req.cmd != ZYGOTE_CMD_SPAWN || nfds != 2 || rfds[0] < 0 || rfds[1] < 0) {
            if (rfds[0] >= 0) sc1(SYS_close, rfds[0]);
            if (rfds[1] >= 0) sc1(SYS_close, rfds[1]);
            struct ZygoteResp err_resp = { -1, EINVAL };
            if (send_ctrl(&err_resp, sizeof(err_resp)) != (long)sizeof(err_resp)) {
                host_exit_group(0);
            }
            continue;
        }

        int shm_fd = rfds[0];
        int ctrl_fd = rfds[1];
        int32_t expected_ppid = (int32_t)sc1(SYS_getpid, 0);
        int child_pidfd = -1;
        long fpid = zygote_clone_child(&child_pidfd);
        if (fpid == 0) {
            /* Move shm_fd -> 3 and ctrl_fd -> 4 safely (replacing inherited zygote fd 4).
             * Single-threaded --zygote holds no fds >= 5, so skip redundant close_fds_from(5). */
            install_helper_fds(shm_fd, ctrl_fd, 0, 126);
            uint32_t flags = g_zygote_vdso_premapped ? BOOT_RUN_FLAG_SKIP_HELLO : 0u;
            guest_bootstrap_and_run(hwcap, hwcap2, host_vdso, expected_ppid, flags);
        }

        sc1(SYS_close, shm_fd);
        sc1(SYS_close, ctrl_fd);
        struct ZygoteResp resp;
        if (fpid > 0) {
            resp.child_pid = (int32_t)fpid;
            resp.err = 0;
        } else {
            resp.child_pid = -1;
            resp.err = (int32_t)(-fpid);
            if (child_pidfd >= 0) {
                sc1(SYS_close, child_pidfd);
                child_pidfd = -1;
            }
        }
        long sr = send_ctrl_with_fd(&resp, sizeof(resp), child_pidfd);
        if (child_pidfd >= 0) {
            sc1(SYS_close, child_pidfd);
        }
        if (sr != (long)sizeof(resp)) {
            host_exit_group(0);
        }
    }
}

/* ---- Main bootstrap entry called from _start(initial_sp) ---- */
void guest_helper_main(uint64_t *init_sp) {
    /* Parse host argv & auxv from initial Linux stack to capture real AT_HWCAP/AT_HWCAP2/vDSO */
    uint64_t argc = init_sp[0];
    const char **argv = (const char **)(init_sp + 1);
    uint64_t *p = init_sp + 1 + argc + 1; /* past argv + NULL */
    while (*p != 0) p++;                  /* past envp */
    p++;                                  /* past envp NULL -> auxv */

    uint64_t hwcap = 0, hwcap2 = 0, host_vdso = 0, host_pagesz = 4096ULL;
    while (p[0] != AT_NULL) {
        if (p[0] == AT_PAGESZ) host_pagesz = p[1];
        else if (p[0] == AT_HWCAP) hwcap = p[1];
        else if (p[0] == AT_HWCAP2) hwcap2 = p[1];
        else if (p[0] == AT_SYSINFO_EHDR) host_vdso = p[1];
        p += 2;
    }

    if (host_pagesz < 4096ULL || host_pagesz > 65536ULL ||
        (host_pagesz & (host_pagesz - 1ULL)) != 0) {
        host_pagesz = 4096ULL;
    }
    g_page_size = host_pagesz;
    g_page_mask = ~(host_pagesz - 1ULL);
    g_sigret_va = NATIVE_SIGRET_STUB_VA;

    g_has_sme = (hwcap2 & HWCAP2_SME_BIT) ? 1u : 0u;
    g_has_dit = (hwcap & (1ULL << 24)) ? 1u : 0u;
    g_ever_multithreaded = 0u;
    uint64_t cntfrq = read_cntfrq();
    if (cntfrq == 0) cntfrq = 19200000ULL;
    g_spin_active_ticks = spin_ticks_for_us(cntfrq, 40ULL);
    g_spin_mt_ticks = spin_ticks_for_us(cntfrq, 8ULL);
    g_spin_short_ticks = spin_ticks_for_us(cntfrq, 5ULL);
    g_spin_fork_ticks = spin_ticks_for_us(cntfrq, 200ULL);

    /* Close any extra fds >= 5 opened by /system/bin/linker64 (e.g. ZipArchiveCache APK fd)
     * while preserving 0..2, NATIVE_FD_SHM (3), and NATIVE_FD_CTRL (4). */
    close_fds_from(5u);

    /* Abort immediately if the helper, initial stack, or host vDSO landed inside the guest VA
     * window (< 256 GiB): installing seccomp here would cause infinite SIGSYS recursion. */
    if ((uint64_t)(uintptr_t)&_start < NATIVE_GUEST_VA_LIMIT ||
        (uint64_t)(uintptr_t)init_sp < NATIVE_GUEST_VA_LIMIT ||
        (host_vdso != 0 && host_vdso < NATIVE_GUEST_VA_LIMIT)) {
        debug_err("appine_native_guest: helper/stack/vdso mapped below 256 GiB\n");
        host_exit_group(119);
    }

    /* Ensure the entire [64 KiB, 256 GiB) guest VA window starts unmapped. */
    sc2(SYS_munmap, (long)NATIVE_GUEST_VA_MIN,
        (long)(NATIVE_GUEST_VA_LIMIT - NATIVE_GUEST_VA_MIN));

    /* Resolve host kernel vDSO clock entry points once (inherited by all --zygote children). */
    resolve_host_vdso(host_vdso);

    for (uint64_t i = 1; i < argc; i++) {
        if (str_eq(argv[i], "--zygote")) {
            zygote_loop(hwcap, hwcap2, host_vdso);
        }
    }

    guest_bootstrap_and_run(hwcap, hwcap2, host_vdso, 0, 0u);
}
