#ifndef APPINE_NATIVE_GUEST_PROTOCOL_H
#define APPINE_NATIVE_GUEST_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#define NATIVE_SHM_MAGIC        0x41504E56u /* "APNV" */
#define NATIVE_SHM_VERSION      4u
#define NATIVE_MAX_SLOTS        128u

/* Guest virtual address window: [64 KiB, 256 GiB).
 * Helper code/stack/shm live at >= 0x40_0000_0000 (on Android 17, >= 0x55_0000_0000).
 * A 6-instruction seccomp-bpf checks arch == AUDIT_ARCH_AARCH64 and (ip >> 32) >= 0x40
 * before allowing syscalls; all guest syscalls trap with SECCOMP_RET_TRAP. */
#define NATIVE_GUEST_VA_MIN     0x0000010000ULL
#define NATIVE_GUEST_VA_LIMIT   0x4000000000ULL
#define NATIVE_GUEST_VA_HI32    0x40u

#define NATIVE_ET_DYN_BASE      0x0400000000ULL /* 16 GiB */
#define NATIVE_MMAP_FLOOR       0x0800000000ULL /* 32 GiB */
#define NATIVE_LARGE_CAGE_TOP   0x3000000000ULL /* 192 GiB (160 GiB protected from small hints) */
#define NATIVE_MMAP_TOP         0x3700000000ULL /* 220 GiB */
#define NATIVE_INTERP_BASE      0x3800000000ULL /* 224 GiB */
#define NATIVE_STACK_TOP        0x3ff0000000ULL /* ~255.75 GiB */
#define NATIVE_STACK_SIZE       0x0000800000ULL /* 8 MiB */
#define NATIVE_SIGRET_STUB_VA   0x3ff8000000ULL /* 1 host page RX: mov x8,#139; svc #0 */
#define NATIVE_FAST_SVC_PTR_OFF  64u            /* +0x40 in SIGRET_STUB_VA: &native_fast_svc_entry */
#define NATIVE_FAST_VDSO_PTR_OFF 72u            /* +0x48 in SIGRET_STUB_VA: &native_fast_vdso_entry */
#define NATIVE_VDSO_STUBS_OFF   128u            /* +0x80 in SIGRET_STUB_VA: 3x32B stubs + 32B disp */
#define NATIVE_VDSO_RET_PCS_OFF 256u            /* +0x100 in SIGRET_STUB_VA: uint64_t ret_pcs[3] */

/* Per-thread sigaltstack size & alignment (256 KiB; ThreadCtx lives at sp & ~(ALTSTACK_SIZE-1)). */
#define NATIVE_ALTSTACK_SIZE    0x40000ULL
#define NATIVE_ALTSTACK_MASK    (~(NATIVE_ALTSTACK_SIZE - 1ULL))

/* Inherited file descriptors passed to helper on execve. */
#define NATIVE_FD_SHM           3
#define NATIVE_FD_CTRL          4

/* Slot states */
#define SLOT_FREE               0u
#define SLOT_IDLE               1u
#define SLOT_REQ_READY          2u
#define SLOT_RESP_READY         3u

/* Guest -> Host RPC operations */
#define RPC_SYSCALL             1u
#define RPC_KICK                2u
#define RPC_FAULT               3u
#define RPC_FORK_DONE           4u
#define RPC_VFORK_WAIT          5u
#define RPC_MAP_DONE            7u
#define RPC_UNMAP_NOTIFY        8u
#define RPC_RELEASE_HOLD        9u
#define RPC_MREMAP_NOTIFY       10u
#define RPC_FP_SYNCED           11u

/* Host -> Guest actions */
#define ACT_RESUME              1u
#define ACT_EXIT_THREAD         2u
#define ACT_EXIT_GROUP          3u
#define ACT_MAP_FD              4u
#define ACT_MAP_ANON            5u
#define ACT_CLONE_THREAD        6u
#define ACT_FORK_PROC           7u
#define ACT_DELIVER_SIG         8u
#define ACT_SIGRETURN           9u
#define ACT_UNMAP               10u
#define ACT_MLOCK_OP            11u
#define ACT_FETCH_FP            12u

/* NativeSlot.regs_valid values */
#define REGS_VALID_NONE         0u
#define REGS_VALID_FULL         1u /* GPRs + SP/PC/PSTATE + TPIDR/FPCR/FPSR/v0..v31 */
#define REGS_VALID_GPRS         2u /* GPRs + SP/PC/PSTATE only; FP/TPIDR live in helper */

/* ACT_DELIVER_SIG aux_u32 flags: low bit keeps live hardware FP/TPIDR; bits [15:8] hold count
 * (0..=64) of guest k_fpsimd_ctx frame VAs to patch (aux0..aux3 for <= 4, slot->v[0..n] > 4). */
#define DELIVER_SIG_KEEP_LIVE_FP (1u << 0)

/* NativeShmHeader.hdr_flags bitmask (offset 52) */
#define HDR_FLAG_NO_LOCAL_SYSCALLS (1u << 0) /* ptrace / guest seccomp active: route syscalls to kernel */
#define HDR_FLAG_TIME_NS_OFFSETS   (1u << 1) /* non-zero monotonic/boottime time-ns offsets active */
#define HDR_FLAG_KERNEL_FUTEX      (1u << 2) /* futex2 / PI futex used: share kernel futex wait queue */
#define HDR_FLAG_READ_IMPLIES_EXEC (1u << 3) /* personality READ_IMPLIES_EXEC active */
#define HDR_FLAG_MDWE              (1u << 4) /* PR_SET_MDWE REFUSE_EXEC_GAIN active */
#define HDR_FLAG_MCL_FUTURE        (1u << 5) /* mlockall(MCL_FUTURE) active: check RLIMIT_MEMLOCK in kernel */

/* ACT_MAP_FD flag bits encoded in aux_u32 high bits (low 3 bits = prot) */
#define MAP_FD_FLAG_PINNED      (1u << 8)
#define MAP_FD_FLAG_ACK_VA      (1u << 9)
#define MAP_FD_FLAG_NO_REWRITE  (1u << 10)
#define MAP_FD_FLAG_EXEC_MEMFD  (1u << 11)
#define MAP_FD_FLAG_NO_WRITE     (1u << 12)
#define MAP_FD_FLAG_NO_EXEC      (1u << 13)
#define MAP_FD_FLAG_PATCHED_EXEC (1u << 14)

/* ACT_FORK_PROC aux0 option flags */
#define FORK_OPT_FAST_RESUME    (1u << 0)

/* ACT_RESUME aux_u32 flag bits for RPC_FORK_DONE child (clone without CLONE_VM) */
#define FORK_RESUME_SET_SP      (1u << 0)
#define FORK_RESUME_SET_TLS     (1u << 1)

/* BOOT_CMD_GO / BOOT_CMD_MAP_SEG flag bits */
#define BOOT_GO_FLAG_FAST_SVC    (1u << 0)
#define BOOT_MAP_FLAG_DIRECT     (1u << 1)
#define BOOT_MAP_FLAG_EXEC_MEMFD (1u << 2)
#define BOOT_MAP_FLAG_VVAR         (1u << 3)
#define BOOT_MAP_FLAG_VDSO         (1u << 4)
#define BOOT_MAP_FLAG_PATCHED_EXEC (1u << 5)
#define BOOT_MAP_FLAG_VDSO_PATCHED (1u << 6)

#define ZYGOTE_PREMAP_FLAG_VDSO_PATCHED (1u << 0)

/* Position-independent pre-patched Fast-SVC island appended at file offset `seg_len` inside a
 * sealed ExecMemfdCache memfd (mapped read-only at `seg_start + FAST_SVC_PIC_ISLAND_DELTA`). */
#define FAST_SVC_PIC_ISLAND_MAGIC   0x49534c4450494331ULL /* "1CIPLDSI" */
#define FAST_SVC_PIC_ISLAND_DELTA   (-(32LL << 20))       /* -32 MiB (-0x0200_0000) */
#define FAST_SVC_PIC_MAX_SEG_BYTES  (60ULL << 20)         /* guarantees +/-128 MiB b/bl range */
#define FAST_SVC_PIC_DISPATCH_OFF   64u
#define FAST_SVC_PIC_STUBS_OFF      128u

struct FastSvcPicIslandHdr {
    uint64_t magic;        /* +0x00: FAST_SVC_PIC_ISLAND_MAGIC */
    uint64_t table_off;    /* +0x08: FAST_SVC_PIC_STUBS_OFF + count * 32 */
    uint64_t count;        /* +0x10: number of patched svc #0 sites (1..=2048) */
    int64_t  island_delta; /* +0x18: island_va - seg_start (FAST_SVC_PIC_ISLAND_DELTA) */
    uint64_t seg_len;      /* +0x20: aligned segment bytes [0..seg_len) in memfd */
    uint64_t island_len;   /* +0x28: aligned island bytes [seg_len..seg_len+island_len) in memfd */
    uint64_t _pad[2];      /* +0x30..+0x40 */
};

/* Bootstrap commands over ctrl_sock (before seccomp is armed) */
#define BOOT_CMD_MAP_SEG        1u
#define BOOT_CMD_MAP_STACK      2u
#define BOOT_CMD_GO             3u
#define BOOT_CMD_ATTACH_SHM     4u

/* Batched bootstrap limits & inline stack staging in slots[0] (inline_in + inline_out = 48 KiB) */
#define BOOT_BATCH_MAX_MSGS     68u /* up to 64 PT_LOAD + vvar + vdso + stack + go */
#define BOOT_BATCH_MAX_FDS      64u
#define BOOT_FD_NONE            0xffffffffULL
#define BOOT_INLINE_STACK_MAX   (NATIVE_INLINE_IN_MAX + NATIVE_INLINE_OUT_MAX)

/* Pre-forked Zygote spawner protocol (`libappine_native_guest.so --zygote`) */
#define ZYGOTE_MAGIC            0x41505A47u /* "APZG" */
#define ZYGOTE_CMD_SPAWN        1u
#define ZYGOTE_CMD_PREMAP_VDSO  2u
#define ZYGOTE_CMD_FORK_SPARE   3u

struct ZygoteReq {
    uint32_t magic;
    uint32_t cmd;
};

struct ZygoteResp {
    int32_t  child_pid;
    int32_t  err;
};

struct BootHello {
    uint32_t magic;
    uint32_t version;
    int32_t  host_pid;
    int32_t  host_tid;
    uint64_t hwcap;
    uint64_t hwcap2;
    uint64_t host_vdso;
    uint64_t helper_base;
};

struct ZygotePremapReq {
    uint32_t magic;
    uint32_t cmd;
    uint64_t vvar_base;
    uint64_t vvar_len;
    uint64_t vdso_base;
    uint64_t vdso_len;
    uint64_t vdso_filesz;
    uint32_t vdso_clock_offs[3];
    uint32_t vdso_flags;
};

struct ZygotePremapResp {
    int32_t  err;
    uint32_t memfd_exec_blocked;
    struct BootHello hello;
};

struct BootMsg {
    uint32_t cmd;
    uint32_t prot;
    uint64_t vaddr;
    uint64_t memsz;
    uint64_t file_off;
    uint64_t filesz;
    uint64_t aux0;
    uint64_t aux1;
};

/* Shared header (64 bytes): includes process-global immutable ID cache
 * (invalidated/updated atomically by core/kernel on execve/fork/vfork/set*id/reparent). */
struct NativeShmHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t max_slots;
    uint32_t id_valid;       /* offset 12: 1 when ids[0..5] are valid */
    uint32_t ids[6];         /* offset 16..40: [pid, ppid, uid, euid, gid, egid] */
    uint32_t ctrl_rx_seq;    /* offset 40..44: incremented after each runtime recv_ctrl */
    uint32_t ctrl_rx_wait;   /* offset 44..48: 1 while host waits on ctrl_rx_seq */
    uint32_t memfd_exec_blocked; /* offset 48..52: 1 if host SELinux denied memfd PROT_EXEC */
    uint32_t hdr_flags;      /* offset 52..56: HDR_FLAG_* bitmask */
    uint32_t unmap_tx_seq;   /* offset 56..60: incremented under g_mem_lock per tracked unmap RPC */
    uint32_t release_mem_seq;/* offset 60..64: odd = host requested MADV_DONTNEED self-release */
};

/* Inline short-path & 4-slice inline I/O staging buffer constants in NativeSlot */
#define NATIVE_INLINE_PATH_MAX   256u
#define NATIVE_INLINE_IN_MAX     16384u
#define NATIVE_INLINE_OUT_MAX    32768u
#define NATIVE_INLINE_MAX_SLICES 4u
#define INLINE_FLAG_PATH_VALID   (1u << 0)
/* Hot CL0 reply_flags bitmask (offset 52 in NativeSlot) */
#define REPLY_FLAG_INLINE_OUT    (1u << 0)
/* Per-entry flags in NativeInlineSlice.flags (used on inline_out_caps; 0 otherwise). */
#define INLINE_OUT_CAP_PROBED       0u
#define INLINE_OUT_CAP_STATELESS    (1u << 0) /* unprobed stateless/single-page; survives MT unlocked */
#define INLINE_OUT_CAP_MT_NONSTREAM (1u << 1) /* MT-probed non-stream (regular file read / cross-page pread) */

struct NativeInlineSlice {
    uint64_t va;
    uint16_t off;
    uint16_t len;
    uint32_t flags;
};

/* Exactly 50688 bytes (792 * 64B), 64-byte aligned per thread slot. */
struct NativeSlot {
    /* Cache line 0 (0..64): hot synchronization & opcode */
    uint32_t state;
    uint32_t host_wait;
    uint32_t guest_wait;
    uint32_t op;
    uint32_t action;
    uint32_t aux_u32;
    int32_t  host_tid;
    int32_t  guest_tid;
    uint64_t nr;
    uint64_t ret;
    uint32_t regs_valid;     /* offset 48..52: REGS_VALID_{NONE,FULL,GPRS} (in hot CL0) */
    uint32_t reply_flags;    /* offset 52..56: REPLY_FLAG_* (in hot CL0) */
    uint64_t _pad0_u64;

    /* Cache line 1 (64..128): syscall args & primary reply payload */
    uint64_t args[6];
    uint64_t aux0;
    uint64_t aux1;

    /* Cache line 2 (128..192): extended params & core guest registers */
    uint64_t aux2;
    uint64_t aux3;
    uint64_t aux4;
    uint64_t aux5;
    uint64_t pc;
    uint64_t sp;
    uint64_t tpidr;
    uint64_t pstate;

    /* Cold register snapshot (192..1024): used for clone, signal delivery, sigreturn */
    uint64_t x[31];          /* 192..440 (248 B) */
    uint32_t fpcr;           /* 440..444 */
    uint32_t fpsr;           /* 444..448 */
    uint32_t _pad_cl7;       /* 448..452 */
    uint32_t _pad1;          /* 452..456 */
    uint64_t _align_v;       /* 456..464 */
    uint64_t v[64];          /* 464..976 (32 x 128-bit NEON regs) */
    uint64_t last_map_seq;   /* 976..984: piggybacked VA ack seq (release) */
    uint64_t last_map_va;    /* 984..992: piggybacked VA result */
    uint64_t last_map_len;   /* 992..1000: piggybacked aligned len */
    uint64_t last_map_commit_seq; /* 1000..1008: global helper commit order under g_mem_lock */
    uint64_t _pad2[2];       /* 1008..1024 */

    /* Inline path & 4-slice I/O staging header + slice tables (1024..1280) */
    uint8_t  inline_in_cnt;                              /* 1024 */
    uint8_t  inline_out_cap_cnt;                         /* 1025 */
    uint8_t  inline_out_cnt;                             /* 1026 */
    uint8_t  _pad_inline0;                               /* 1027 */
    uint32_t inline_flags;                               /* 1028..1032: INLINE_FLAG_* */
    uint16_t inline_path_len;                            /* 1032..1034: 0..=255 bytes excl. NUL */
    uint8_t  _pad_inline1[6];                            /* 1034..1040 (align slices to 8B) */
    struct NativeInlineSlice inline_in_slices[NATIVE_INLINE_MAX_SLICES];  /* 1040..1104 */
    struct NativeInlineSlice inline_out_caps[NATIVE_INLINE_MAX_SLICES];   /* 1104..1168 */
    struct NativeInlineSlice inline_out_slices[NATIVE_INLINE_MAX_SLICES]; /* 1168..1232 */
    uint8_t  _pad_inline2[48];                           /* 1232..1280 (align buffers to 64B) */

    /* Cache-line-aligned inline path & I/O staging buffers (1280..50688) */
    uint8_t  inline_path[NATIVE_INLINE_PATH_MAX];        /* 1280..1536 */
    uint8_t  inline_in[NATIVE_INLINE_IN_MAX];            /* 1536..17920 */
    uint8_t  inline_out[NATIVE_INLINE_OUT_MAX];          /* 17920..50688 */
};

struct NativeShm {
    struct NativeShmHeader hdr;
    struct NativeSlot slots[NATIVE_MAX_SLOTS];
};

_Static_assert(sizeof(struct NativeShmHeader) == 64, "NativeShmHeader must be 64B");
_Static_assert(offsetof(struct NativeShmHeader, id_valid) == 12, "id_valid offset");
_Static_assert(offsetof(struct NativeShmHeader, ids) == 16, "ids offset");
_Static_assert(offsetof(struct NativeShmHeader, hdr_flags) == 52, "hdr_flags offset");
_Static_assert(HDR_FLAG_NO_LOCAL_SYSCALLS == 1u, "HDR_FLAG_NO_LOCAL_SYSCALLS bit 0");
_Static_assert(HDR_FLAG_TIME_NS_OFFSETS == 2u, "HDR_FLAG_TIME_NS_OFFSETS bit 1");
_Static_assert(sizeof(struct NativeInlineSlice) == 16, "NativeInlineSlice must be 16B");
_Static_assert(offsetof(struct NativeSlot, regs_valid) == 48, "regs_valid must be in CL0");
_Static_assert(offsetof(struct NativeSlot, reply_flags) == 52, "reply_flags must be in CL0");
_Static_assert(offsetof(struct NativeSlot, inline_in_cnt) == 1024, "inline_in_cnt offset");
_Static_assert(offsetof(struct NativeSlot, inline_flags) == 1028, "inline_flags offset");
_Static_assert(offsetof(struct NativeSlot, inline_path_len) == 1032, "inline_path_len offset");
_Static_assert(offsetof(struct NativeSlot, inline_in_slices) == 1040, "inline_in_slices offset");
_Static_assert(offsetof(struct NativeSlot, inline_out_caps) == 1104, "inline_out_caps offset");
_Static_assert(offsetof(struct NativeSlot, inline_out_slices) == 1168, "inline_out_slices offset");
_Static_assert(offsetof(struct NativeSlot, inline_path) == 1280, "inline_path offset");
_Static_assert(offsetof(struct NativeSlot, inline_in) == 1536, "inline_in offset");
_Static_assert(offsetof(struct NativeSlot, inline_out) == 17920, "inline_out offset");
_Static_assert(offsetof(struct NativeSlot, inline_out) ==
                   offsetof(struct NativeSlot, inline_in) + NATIVE_INLINE_IN_MAX,
               "inline_in and inline_out must be contiguous for BOOT_INLINE_STACK_MAX");
_Static_assert(BOOT_INLINE_STACK_MAX == 49152u, "BOOT_INLINE_STACK_MAX must be 48 KiB");
_Static_assert(sizeof(struct NativeSlot) == 50688, "NativeSlot must be 50688B");
_Static_assert(sizeof(struct BootHello) == 48, "BootHello must be 48B");
_Static_assert(sizeof(struct BootMsg) == 56, "BootMsg must be 56B");
_Static_assert(sizeof(struct ZygoteReq) == 8, "ZygoteReq must be 8B");
_Static_assert(sizeof(struct ZygoteResp) == 8, "ZygoteResp must be 8B");
_Static_assert(sizeof(struct ZygotePremapReq) == 64, "ZygotePremapReq must be 64B");
_Static_assert(sizeof(struct ZygotePremapResp) == 56, "ZygotePremapResp must be 56B");
_Static_assert(sizeof(struct FastSvcPicIslandHdr) == 64, "FastSvcPicIslandHdr must be 64B");
_Static_assert(offsetof(struct FastSvcPicIslandHdr, table_off) == 8, "table_off offset");
_Static_assert(NATIVE_SIGRET_STUB_VA == 0x3ff8000000ULL, "PIC island hardcodes SIGRET_STUB_VA");
_Static_assert(NATIVE_FAST_SVC_PTR_OFF == 64u, "PIC island hardcodes NATIVE_FAST_SVC_PTR_OFF");
_Static_assert(NATIVE_FAST_VDSO_PTR_OFF == 72u, "vDSO stubs hardcode NATIVE_FAST_VDSO_PTR_OFF");
_Static_assert(NATIVE_VDSO_STUBS_OFF == 128u, "vDSO stubs hardcode NATIVE_VDSO_STUBS_OFF");
_Static_assert(NATIVE_VDSO_RET_PCS_OFF == 256u, "vDSO stubs hardcode NATIVE_VDSO_RET_PCS_OFF");

#endif /* APPINE_NATIVE_GUEST_PROTOCOL_H */
