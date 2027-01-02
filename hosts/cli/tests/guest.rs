//! End-to-end tests: tests/guest/*.S are assembled into static ELFs with the host `cc`, and
//! tests/guest/*.c are compiled into programs statically linked with musl by `musl-gcc`, then they
//! are run by appine-run. Each test case runs under Tier 0, Tier 1, and (on 4 KiB-page hosts)
//! Tier 2 separately, and the results must be the same.
//!
//! Without musl-gcc (Debian/Ubuntu's musl-tools) the C programs are skipped; with
//! `APPINE_REQUIRE_MUSL=1` (as CI sets) that becomes a failure.
//!
//! Producing Linux aarch64 ELFs needs a Linux arm64 host (design doc §13.3); on other hosts the
//! whole file is not compiled.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn tiers() -> &'static [&'static str] {
    if appine_kernel::direct_arena_supported() {
        &["0", "1", "2"]
    } else {
        &["0", "1"]
    }
}

fn machine_tiers() -> &'static [appine_kernel::Tier] {
    if appine_kernel::direct_arena_supported() {
        &[
            appine_kernel::Tier::Interpreter,
            appine_kernel::Tier::Dbt,
            appine_kernel::Tier::DirectArena,
        ]
    } else {
        &[appine_kernel::Tier::Interpreter, appine_kernel::Tier::Dbt]
    }
}

#[test]
fn hello_world() {
    for (tier, out) in run("hello", &[]) {
        assert_eq!(stdout(&out), "Hello from appine!\n", "tier {tier}");
        assert_eq!(out.status.code(), Some(0), "tier {tier}: {}", stderr(&out));
    }
}

#[test]
fn options_without_a_value_refuse_one() {
    // `--pty=0` used to turn the PTY on: an inline value on a flag is a usage error (2), while an
    // option with a value still takes it inline (a missing program is 127)
    let appine_run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(args)
            .output()
            .unwrap()
            .status
            .code()
    };
    for flag in [
        "--pty=0",
        "--no-pty=1",
        "--stats=no",
        "--init=0",
        "--always-map-low-ports=0",
        "--help=1",
        "--version=1",
    ] {
        assert_eq!(appine_run(&[flag, "/nonexistent"]), Some(2), "{flag}");
    }
    assert_eq!(appine_run(&["--tier=7", "/nonexistent"]), Some(2));
    assert_eq!(appine_run(&["--tier=0", "/nonexistent"]), Some(127));
    // `--native-guest` is only accepted with `--tier 3` (in either order)
    for args in [
        &["--native-guest=/nonexistent", "/nonexistent"][..],
        &["--tier=1", "--native-guest=/nonexistent", "/nonexistent"][..],
        &["--tier=2", "--native-guest=/nonexistent", "/nonexistent"][..],
        &["--tier=3", "--native-guest=", "/nonexistent"][..],
    ] {
        assert_eq!(appine_run(args), Some(2), "{args:?}");
    }
    // `--tier 3` with an unreadable/missing helper fails with TierUnavailable (126) and mentions
    // `--native-guest` in stderr
    for args in [
        &["--tier=3", "--native-guest=/nonexistent", "/nonexistent"][..],
        &["--native-guest=/nonexistent", "--tier=3", "/nonexistent"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(126), "{args:?}");
        assert!(
            stderr(&out).contains("--native-guest"),
            "{args:?}: expected --native-guest in stderr, got: {}",
            stderr(&out)
        );
    }
}

struct TempPaths(Vec<PathBuf>);

impl Drop for TempPaths {
    fn drop(&mut self) {
        for p in &self.0 {
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(p);
            } else {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

const FREESTANDING_PIE_FLAGS: &[&str] = &[
    "-O2",
    "-nostdlib",
    "-ffreestanding",
    "-fno-builtin",
    "-fno-stack-protector",
    "-fvisibility=hidden",
    "-fPIE",
    "-pie",
    "-Wl,--no-dynamic-linker",
    "-Wl,-Bsymbolic",
    "-Wl,-z,max-page-size=16384",
    "-Wl,--build-id=none",
    "-Wall",
    "-Wextra",
    "-Werror",
];

fn compile_freestanding_pie(
    cc: &str,
    extra_flags: &[&str],
    inputs: &[&Path],
    out_path: &Path,
    label: &str,
) {
    let status = Command::new(cc)
        .args(FREESTANDING_PIE_FLAGS)
        .args(extra_flags)
        .args(inputs)
        .arg("-o")
        .arg(out_path)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {cc} for {label}: {e}"));
    assert!(
        status.status.success(),
        "compiling {label} failed:\n{}{}",
        stdout(&status),
        stderr(&status)
    );
}

fn build_native_guest_helper(cc: &str, out_path: &Path) {
    let native_guest_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../core/kernel/native_guest");
    let guest_c = native_guest_dir.join("guest.c");
    let guest_s = native_guest_dir.join("guest_asm.S");
    compile_freestanding_pie(
        cc,
        &[
            "-mgeneral-regs-only",
            "-mno-outline-atomics",
            "-fno-jump-tables",
        ],
        &[&guest_c, &guest_s],
        out_path,
        "native guest helper",
    );
}

fn create_empty_rootfs_tar(empty_dir: &Path, tar_path: &Path) {
    let _ = std::fs::remove_dir_all(empty_dir);
    let _ = std::fs::remove_file(tar_path);
    std::fs::create_dir_all(empty_dir).unwrap();
    let tar = Command::new("tar")
        .args(["-czf"])
        .arg(tar_path)
        .args(["-C"])
        .arg(empty_dir)
        .arg(".")
        .status()
        .expect("tar failed");
    assert!(tar.success());
}

#[test]
fn tier3_native_exec_runs_below_256gib_with_getpid_and_fork() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_native_exec_runs_below_256gib_with_getpid_and_fork: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest.so");
    let (_, guest_src_base) = output("tier3_native_probe");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_native_probe_bin");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
typedef unsigned long u64;

static inline long sc5(long nr, long a0, long a1, long a2, long a3, long a4) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                     : "memory", "cc");
    return x0;
}

static char *put_str(char *p, const char *s) {
    while (*s) *p++ = *s++;
    return p;
}

static char *put_hex(char *p, u64 v) {
    *p++ = '0';
    *p++ = 'x';
    int started = 0;
    for (int shift = 60; shift >= 0; shift -= 4) {
        int d = (int)((v >> shift) & 0xf);
        if (d != 0 || started || shift == 0) {
            started = 1;
            *p++ = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
        }
    }
    return p;
}

static char *put_dec(char *p, long v) {
    if (v < 0) {
        *p++ = '-';
        v = -v;
    }
    char tmp[24];
    int n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    } while (v > 0);
    while (n > 0) *p++ = tmp[--n];
    return p;
}

static void write_all(const char *buf, long len) {
    long off = 0;
    while (off < len) {
        long r = sc5(64, 1, (long)(buf + off), len - off, 0, 0);
        if (r <= 0) break;
        off += r;
    }
}

static void emit_line(const char *role, u64 pc, u64 sp, long pid, const char *k4, long v4) {
    char buf[192];
    char *p = buf;
    p = put_str(p, role);
    p = put_str(p, " pc=");
    p = put_hex(p, pc);
    p = put_str(p, " sp=");
    p = put_hex(p, sp);
    p = put_str(p, " pid=");
    p = put_dec(p, pid);
    p = put_str(p, k4);
    p = put_dec(p, v4);
    *p++ = '\n';
    write_all(buf, (long)(p - buf));
}

__attribute__((noreturn)) void _start(void) {
    volatile u64 parent_sp_anchor = 0;
    u64 parent_pc = (u64)(void *)&_start;
    u64 parent_sp = (u64)(void *)&parent_sp_anchor;
    long parent_pid = sc5(172, 0, 0, 0, 0, 0); /* SYS_getpid */

    /* Linux aarch64 fork via SYS_clone(SIGCHLD, 0, 0, 0, 0). */
    long child = sc5(220, 17, 0, 0, 0, 0);
    if (child < 0) {
        sc5(94, 10, 0, 0, 0, 0);
    }
    if (child == 0) {
        volatile u64 child_sp_anchor = 0;
        u64 child_pc = (u64)(void *)&_start;
        u64 child_sp = (u64)(void *)&child_sp_anchor;
        long pid = sc5(172, 0, 0, 0, 0, 0);  /* SYS_getpid */
        long ppid = sc5(173, 0, 0, 0, 0, 0); /* SYS_getppid */
        emit_line("child", child_pc, child_sp, pid, " ppid=", ppid);
        sc5(94, 42, 0, 0, 0, 0); /* SYS_exit_group(42) */
        __builtin_unreachable();
    }

    int wstatus = 0;
    long waited = sc5(260, child, (long)&wstatus, 0, 0, 0); /* SYS_wait4 */
    if (waited != child || wstatus != (42 << 8)) {
        sc5(94, 11, 0, 0, 0, 0);
    }

    emit_line("parent", parent_pc, parent_sp, parent_pid, " child=", child);
    sc5(94, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    compile_freestanding_pie(
        &cc,
        &[],
        &[&guest_src_path],
        &guest_bin_path,
        "tier 3 probe guest",
    );

    const NATIVE_VA_LIMIT: u64 = 0x40_0000_0000; // 256 GiB

    let parse_u64 = |line: &str, key: &str| -> u64 {
        let token = line
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix(key))
            .unwrap_or_else(|| panic!("missing {key} in line: {line}"));
        if let Some(hex) = token.strip_prefix("0x") {
            u64::from_str_radix(hex, 16)
                .unwrap_or_else(|e| panic!("invalid hex {token} in {line}: {e}"))
        } else {
            token
                .parse::<u64>()
                .unwrap_or_else(|e| panic!("invalid int {token} in {line}: {e}"))
        }
    };
    let run_tier3 = |native_exec: &str, label: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", "3", "--native-guest"])
            .arg(&helper_path)
            .args(["--env", &format!("APPINE_NATIVE_EXEC={native_exec}")])
            .arg(&guest_bin_path)
            .output()
            .unwrap_or_else(|e| panic!("failed to run appine-run --tier 3 ({label}): {e}"));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label} failed: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        out
    };

    // 1. Run natively under --tier 3 --native-guest with APPINE_NATIVE_EXEC=1.
    let native_out = run_tier3("1", "tier 3 native run");
    assert!(
        !stderr(&native_out).contains("appine: internal error"),
        "unexpected internal error in stderr: {}",
        stderr(&native_out)
    );

    let out_str = stdout(&native_out);
    let parent_line = out_str
        .lines()
        .find(|l| l.starts_with("parent "))
        .unwrap_or_else(|| panic!("missing parent line in:\n{out_str}"));
    let child_line = out_str
        .lines()
        .find(|l| l.starts_with("child "))
        .unwrap_or_else(|| panic!("missing child line in:\n{out_str}"));

    let parent_pc = parse_u64(parent_line, "pc=");
    let parent_sp = parse_u64(parent_line, "sp=");
    let parent_pid = parse_u64(parent_line, "pid=");
    let waited_child = parse_u64(parent_line, "child=");

    let child_pc = parse_u64(child_line, "pc=");
    let child_sp = parse_u64(child_line, "sp=");
    let child_pid = parse_u64(child_line, "pid=");
    let child_ppid = parse_u64(child_line, "ppid=");

    assert!(
        parent_pc < NATIVE_VA_LIMIT && parent_sp < NATIVE_VA_LIMIT,
        "expected native < 256 GiB VA for parent: {parent_line}"
    );
    assert!(
        child_pc < NATIVE_VA_LIMIT && child_sp < NATIVE_VA_LIMIT,
        "expected native < 256 GiB VA for child: {child_line}"
    );
    assert!(
        parent_pid > 0,
        "expected positive parent pid: {parent_line}"
    );
    assert!(child_pid > 0, "expected positive child pid: {child_line}");
    assert_ne!(
        child_pid, parent_pid,
        "child pid must differ from parent pid"
    );
    assert_eq!(
        child_pid, waited_child,
        "child getpid must match parent fork return"
    );
    assert_eq!(
        child_ppid, parent_pid,
        "child getppid must match parent getpid"
    );

    // 2. Verify APPINE_NATIVE_EXEC=0 falls back to Tier 1 DBT (>= 256 GiB guest VA).
    let fallback_out = run_tier3("0", "tier 3 DBT fallback");
    let fallback_parent = stdout(&fallback_out)
        .lines()
        .find(|l| l.starts_with("parent "))
        .unwrap_or_else(|| {
            panic!(
                "missing parent line in fallback:\n{}",
                stdout(&fallback_out)
            )
        });
    let fallback_sp = parse_u64(fallback_parent, "sp=");
    assert!(
        fallback_sp >= NATIVE_VA_LIMIT,
        "expected DBT >= 256 GiB stack when APPINE_NATIVE_EXEC=0: {fallback_parent}"
    );
}

#[test]
fn tier3_native_fork_with_concurrent_tracked_unmap_preserves_child_maps() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_native_fork_with_concurrent_tracked_unmap_preserves_child_maps: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_fork_race.so");
    let (_, guest_src_base) = output("tier3_fork_race_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_fork_race_bin");
    let (_, empty_dir) = output("tier3_fork_race_empty");
    let (_, tar_path) = output("tier3_fork_race_empty.tar.gz");
    let (_, store_dir) = output("tier3_fork_race_store");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        empty_dir.clone(),
        tar_path.clone(),
        store_dir.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
typedef unsigned long u64;
typedef unsigned int u32;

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static volatile u32 g_stop = 0;
static volatile u32 g_done = 0;
static volatile u32 g_iters = 0;
static int g_fd = -1;
static u64 g_slot_va = 0;

__attribute__((noreturn)) static void worker_main(void) {
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        /* 1. Tracked PROT_EXEC store file mapping (r-xp via ExecMemfdCache) + tracked SYS_munmap */
        long r = sc6(222, (long)g_slot_va, 4096, 5 /* PROT_READ|PROT_EXEC */,
                     0x12 /* MAP_PRIVATE|MAP_FIXED */, g_fd, 0);
        if (r != (long)g_slot_va) sc6(94, 30, 0, 0, 0, 0, 0);
        if (sc6(215, (long)g_slot_va, 4096, 0, 0, 0, 0) != 0) sc6(94, 31, 0, 0, 0, 0, 0);

        /* 2. Tracked PROT_EXEC file mapping (r-xp) + anonymous MAP_FIXED overwrite (rw-p) */
        r = sc6(222, (long)g_slot_va, 4096, 5 /* PROT_READ|PROT_EXEC */,
                0x12 /* MAP_PRIVATE|MAP_FIXED */, g_fd, 0);
        if (r != (long)g_slot_va) sc6(94, 32, 0, 0, 0, 0, 0);
        r = sc6(222, (long)g_slot_va, 4096, 3 /* PROT_READ|PROT_WRITE */,
                0x32 /* MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED */, -1, 0);
        if (r != (long)g_slot_va) sc6(94, 33, 0, 0, 0, 0, 0);
        if (sc6(215, (long)g_slot_va, 4096, 0, 0, 0, 0) != 0) sc6(94, 34, 0, 0, 0, 0, 0);
        __atomic_add_fetch(&g_iters, 1u, __ATOMIC_RELEASE);
    }
    __atomic_store_n(&g_done, 1u, __ATOMIC_RELEASE);
    sc6(93, 0, 0, 0, 0, 0, 0); /* SYS_exit */
    __builtin_unreachable();
}

static long spawn_worker(void *stack_top) {
    register long x8 __asm__("x8") = 220; /* SYS_clone */
    register long x0 __asm__("x0") = 0x10f00; /* CLONE_VM|FS|FILES|SIGHAND|THREAD */
    register long x1 __asm__("x1") = (long)stack_top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register void (*x9)(void) __asm__("x9") = worker_main;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "br x9\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x9)
        : "memory", "cc");
    return x0;
}

static int parse_hex_u64(const char *s, const char *end, u64 *out, const char **next) {
    u64 v = 0;
    int any = 0;
    while (s < end) {
        char c = *s;
        u64 d;
        if (c >= '0' && c <= '9') d = (u64)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u64)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (u64)(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        any = 1;
        s++;
    }
    if (!any) return 0;
    *out = v;
    *next = s;
    return 1;
}

static int line_contains(const char *line, const char *end, const char *needle) {
    long nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0) return 1;
    for (const char *p = line; p + nlen <= end; p++) {
        long i = 0;
        while (i < nlen && p[i] == needle[i]) i++;
        if (i == nlen) return 1;
    }
    return 0;
}

static int check_child_maps(u64 slot_va) {
    long mfd = sc6(56, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
    if (mfd < 0) return 20;
    static char buf[65536];
    long total = 0;
    while (total < (long)sizeof(buf) - 1) {
        long n = sc6(63, mfd, (long)(buf + total), (long)sizeof(buf) - 1 - total, 0, 0, 0);
        if (n <= 0) break;
        total += n;
    }
    sc6(57, mfd, 0, 0, 0, 0, 0);
    buf[total] = '\0';

    const char *p = buf;
    const char *buf_end = buf + total;
    while (p < buf_end) {
        const char *eol = p;
        while (eol < buf_end && *eol != '\n') eol++;
        u64 start = 0, end = 0;
        const char *q = p;
        if (parse_hex_u64(q, eol, &start, &q) && q < eol && *q == '-' &&
            parse_hex_u64(q + 1, eol, &end, &q)) {
            if (start <= slot_va && end > slot_va) {
                while (q < eol && *q == ' ') q++;
                int has_label = line_contains(p, eol, "tier3_fork_race_file.dat");
                if (q + 4 <= eol && q[0] == 'r' && q[1] == '-' && q[2] == 'x' && q[3] == 'p') {
                    /* File mapping at slot_va MUST keep its label in the forked child. */
                    if (!has_label) return 21;
                } else if (q + 4 <= eol && q[0] == 'r' && q[1] == 'w' && q[2] == '-' && q[3] == 'p') {
                    /* Anonymous MAP_FIXED overwrite MUST NOT retain the old file label. */
                    if (has_label) return 22;
                }
            }
        }
        p = (eol < buf_end) ? (eol + 1) : buf_end;
    }
    return 0;
}

__attribute__((noreturn)) void _start_c(u64 *init_sp) {
    (void)init_sp;

    long fd = sc6(56, -100, (long)"/tier3_fork_race_file.dat", 0, 0, 0, 0);
    if (fd < 0) sc6(94, 2, 0, 0, 0, 0, 0);
    g_fd = (int)fd;

    long slot = sc6(222, 0, 4096, 0 /* PROT_NONE */,
                    0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if (slot < 0) sc6(94, 3, 0, 0, 0, 0, 0);
    g_slot_va = (u64)slot;
    sc6(215, slot, 4096, 0, 0, 0, 0);

    long stack = sc6(222, 0, 65536, 3 /* PROT_READ|PROT_WRITE */,
                     0x22 /* MAP_PRIVATE|MAP_ANONYMOUS */, -1, 0);
    if (stack < 0) sc6(94, 4, 0, 0, 0, 0, 0);

    long tid = spawn_worker((void *)(stack + 65536));
    if (tid < 0) sc6(94, 5, 0, 0, 0, 0, 0);

    while (__atomic_load_n(&g_iters, __ATOMIC_ACQUIRE) < 10u) {
        sc6(124, 0, 0, 0, 0, 0, 0); /* sched_yield */
    }

    for (int i = 0; i < 24; i++) {
        long child = sc6(220, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (child < 0) sc6(94, 10, 0, 0, 0, 0, 0);
        if (child == 0) {
            int rc = check_child_maps(g_slot_va);
            sc6(94, rc, 0, 0, 0, 0, 0);
            __builtin_unreachable();
        }
        int wstatus = 0;
        long w = sc6(260, child, (long)&wstatus, 0, 0, 0, 0);
        if (w != child || wstatus != 0) {
            int code = (wstatus >> 8) & 0xff;
            sc6(94, code ? code : 11, 0, 0, 0, 0, 0);
        }
    }

    __atomic_store_n(&g_stop, 1u, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) {
        sc6(124, 0, 0, 0, 0, 0, 0);
    }
    sc6(94, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  b _start_c\n"
);
"#;
    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    compile_freestanding_pie(
        &cc,
        &["-mno-outline-atomics"],
        &[&guest_src_path],
        &guest_bin_path,
        "tier 3 fork/unmap race guest",
    );

    let _ = std::fs::remove_dir_all(&store_dir);
    create_empty_rootfs_tar(&empty_dir, &tar_path);
    appine_kernel::import_rootfs(&store_dir, &tar_path).unwrap();
    let guest_bytes = std::fs::read(&guest_bin_path).unwrap();
    appine_kernel::write_file(
        &store_dir,
        "/tier3_fork_race_bin",
        &guest_bytes,
        0o755,
        true,
        0,
        0,
    )
    .unwrap();
    appine_kernel::write_file(
        &store_dir,
        "/tier3_fork_race_file.dat",
        &vec![0x42u8; 4096],
        0o755,
        true,
        0,
        0,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args(["--rootfs"])
        .arg(&store_dir)
        .args(["--tier", "3", "--native-guest"])
        .arg(&helper_path)
        .args(["--env", "APPINE_NATIVE_EXEC=1", "/tier3_fork_race_bin"])
        .output()
        .unwrap_or_else(|e| panic!("failed to run tier 3 fork/unmap race guest: {e}"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "tier 3 fork/unmap race failed (21=post-fork stripped label, 22=pre-fork stale label): stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        !stderr(&out).contains("appine: internal error"),
        "unexpected internal error in stderr: {}",
        stderr(&out)
    );
}

#[test]
fn tier3_native_fault_exit_with_invalid_clear_child_tid_preserves_parent() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_native_fault_exit_with_invalid_clear_child_tid_preserves_parent: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_sigsegv_nodefer.so");
    let (_, guest_src_base) = output("tier3_sigsegv_nodefer_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_sigsegv_nodefer_bin");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
typedef unsigned long u64;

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static unsigned char g_child_stack[65536] __attribute__((aligned(16)));

__attribute__((noreturn)) static void child_fault_main(void) {
    /* Point clear_child_tid at an unmapped < 256 GiB address, then trigger a fatal SIGSEGV.
     * Inside fault_handler (with SIGSEGV active), ACT_EXIT_THREAD runs safe_store_u32_guest,
     * which requires SA_NODEFER on SIGSEGV so fault_recover_pc recovers cleanly instead of
     * letting Linux force_sig_fault kill the shared helper process (and the parent!). */
    sc6(96, 0x00100000L, 0, 0, 0, 0, 0); /* SYS_set_tid_address */
    *(volatile unsigned int *)0 = 1u;
    sc6(94, 99, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static long spawn_vm_child(void *stack_top) {
    register long x8 __asm__("x8") = 220; /* SYS_clone */
    register long x0 __asm__("x0") = 0x100 | 17; /* CLONE_VM | SIGCHLD */
    register long x1 __asm__("x1") = (long)stack_top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register void (*x9)(void) __asm__("x9") = child_fault_main;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "br x9\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x9)
        : "memory", "cc");
    return x0;
}

__attribute__((noreturn)) void _start(void) {
    long child = spawn_vm_child(g_child_stack + sizeof(g_child_stack));
    if (child <= 0) {
        sc6(94, 10, 0, 0, 0, 0, 0);
    }
    int wstatus = 0;
    long waited = sc6(260, child, (long)&wstatus, 0, 0, 0, 0); /* SYS_wait4 */
    if (waited != child) {
        sc6(94, 11, 0, 0, 0, 0, 0);
    }
    if ((wstatus & 0x7f) != 11 /* SIGSEGV */) {
        sc6(94, 12, 0, 0, 0, 0, 0);
    }
    const char msg[] = "parent_survived\n";
    sc6(64, 1, (long)msg, (long)(sizeof(msg) - 1), 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    compile_freestanding_pie(
        &cc,
        &[],
        &[&guest_src_path],
        &guest_bin_path,
        "tier 3 sigsegv nodefer guest",
    );

    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args(["--tier", "3", "--native-guest"])
        .arg(&helper_path)
        .args(["--env", "APPINE_NATIVE_EXEC=1"])
        .arg(&guest_bin_path)
        .output()
        .unwrap_or_else(|e| panic!("failed to run tier 3 sigsegv nodefer guest: {e}"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "parent died or failed after CLONE_VM child faulted with invalid clear_child_tid: stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(stdout(&out), "parent_survived\n");
    assert!(
        !stderr(&out).contains("appine: internal error"),
        "unexpected internal error in stderr: {}",
        stderr(&out)
    );
}

#[test]
fn tier3_clone_without_vm_applies_child_stack_tls_and_ro_memfd() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_clone_without_vm_applies_child_stack_tls_and_ro_memfd: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_clone_stack_ro_memfd.so");
    let (_, guest_src_base) = output("tier3_clone_stack_ro_memfd_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_clone_stack_ro_memfd_bin");
    let (_, store_dir) = output("tier3_clone_stack_ro_memfd_store");
    let (_, empty_dir) = output("tier3_clone_stack_ro_memfd_empty");
    let (_, tar_base) = output("tier3_clone_stack_ro_memfd_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        store_dir.clone(),
        empty_dir.clone(),
        tar_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static unsigned char g_child_stack[65536] __attribute__((aligned(16)));
static unsigned char g_child_tls[64] __attribute__((aligned(16)));

static void child_entry(uint64_t magic) {
    uint64_t cur_sp = 0;
    uint64_t cur_tls = 0;
    __asm__ volatile("mov %0, sp" : "=r"(cur_sp));
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(cur_tls));
    uint64_t stack_lo = (uint64_t)(uintptr_t)g_child_stack;
    uint64_t stack_hi = stack_lo + sizeof(g_child_stack);
    if (magic != 0x123456789abcdef0ULL) sc6(94, 20, 0, 0, 0, 0, 0);
    if (cur_sp < stack_lo || cur_sp > stack_hi) sc6(94, 21, 0, 0, 0, 0, 0);
    if (cur_tls != (uint64_t)(uintptr_t)g_child_tls) sc6(94, 22, 0, 0, 0, 0, 0);
    sc6(94, 42, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static long clone_with_stack_and_tls(void *stack_top, uint64_t tls) {
    uint64_t *sp = (uint64_t *)stack_top;
    sp -= 2;
    sp[0] = (uint64_t)(uintptr_t)child_entry;
    sp[1] = 0x123456789abcdef0ULL;

    /* clone(SIGCHLD | CLONE_SETTLS, sp, 0, tls, 0) without CLONE_VM (like musl clone()) */
    register long x8 __asm__("x8") = 220; /* SYS_clone */
    register long x0 __asm__("x0") = 17 | 0x00080000L; /* SIGCHLD | CLONE_SETTLS */
    register long x1 __asm__("x1") = (long)sp;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = (long)tls;
    register long x4 __asm__("x4") = 0;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldp x1, x0, [sp]\n"
        "br x1\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
        : "memory", "cc");
    return x0;
}

__attribute__((noreturn)) void _start(void) {
    /* 1. Verify write-sealed memfd maps PROT_READ|MAP_SHARED and rejects mprotect(PROT_WRITE). */
    const char name[] = "ro-test";
    long mfd = sc6(279, (long)name, 2 /* MFD_ALLOW_SEALING */, 0, 0, 0, 0); /* SYS_memfd_create */
    if (mfd < 0) sc6(94, 30, 0, 0, 0, 0, 0);
    const char payload[] = "APPINE_SEALED";
    if (sc6(64, mfd, (long)payload, 13, 0, 0, 0) != 13) sc6(94, 31, 0, 0, 0, 0, 0);
    if (sc6(25, mfd, 1033 /* F_ADD_SEALS */, 0x0008 /* F_SEAL_WRITE */, 0, 0, 0) != 0) {
        sc6(94, 32, 0, 0, 0, 0, 0);
    }
    long mapped = sc6(222, 0, 4096, 1 /* PROT_READ */, 1 /* MAP_SHARED */, mfd, 0); /* SYS_mmap */
    if (mapped < 0) sc6(94, 33, 0, 0, 0, 0, 0);
    const char *p = (const char *)(uintptr_t)mapped;
    for (int i = 0; i < 13; i++) {
        if (p[i] != payload[i]) sc6(94, 34, 0, 0, 0, 0, 0);
    }
    /* mprotect(PROT_READ | PROT_WRITE) must fail with -EACCES (-13). */
    long mp = sc6(226, mapped, 4096, 3 /* PROT_READ|PROT_WRITE */, 0, 0, 0); /* SYS_mprotect */
    if (mp != -13) sc6(94, 35, 0, 0, 0, 0, 0);

    /* 2. Verify clone(SIGCHLD | CLONE_SETTLS, child_stack) without CLONE_VM. */
    long child = clone_with_stack_and_tls(
        g_child_stack + sizeof(g_child_stack),
        (uint64_t)(uintptr_t)g_child_tls);
    if (child <= 0) sc6(94, 10, 0, 0, 0, 0, 0);
    int wstatus = 0;
    if (sc6(260, child, (long)&wstatus, 0, 0, 0, 0) != child) sc6(94, 11, 0, 0, 0, 0, 0);
    if ((wstatus & 0x7f) != 0 || ((wstatus >> 8) & 0xff) != 42) sc6(94, 12, 0, 0, 0, 0, 0);

    const char ok[] = "clone_stack_tls_and_ro_memfd_ok\n";
    sc6(64, 1, (long)ok, (long)(sizeof(ok) - 1), 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    compile_freestanding_pie(
        &cc,
        &[],
        &[&guest_src_path],
        &guest_bin_path,
        "tier 3 clone stack tls ro memfd guest",
    );

    let _ = std::fs::remove_dir_all(&store_dir);
    create_empty_rootfs_tar(&empty_dir, &tar_path);
    appine_kernel::import_rootfs(&store_dir, &tar_path).unwrap();
    let guest_bytes = std::fs::read(&guest_bin_path).unwrap();
    appine_kernel::write_file(
        &store_dir,
        "/tier3_clone_stack_bin",
        &guest_bytes,
        0o755,
        true,
        0,
        0,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args(["--rootfs"])
        .arg(&store_dir)
        .args(["--tier", "3", "--native-guest"])
        .arg(&helper_path)
        .args(["--env", "APPINE_NATIVE_EXEC=1", "/tier3_clone_stack_bin"])
        .output()
        .unwrap_or_else(|e| panic!("failed to run tier 3 clone stack guest: {e}"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "tier3 clone(stack, tls) / ro memfd failed: stdout={} stderr={}",
        stdout(&out),
        stderr(&out)
    );
    assert_eq!(stdout(&out), "clone_stack_tls_and_ro_memfd_ok\n");
    assert!(
        !stderr(&out).contains("appine: internal error"),
        "unexpected internal error in stderr: {}",
        stderr(&out)
    );
}

#[test]
fn tier3_large_va_cages_and_file_anon_mremap_dontunmap() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_large_va_cages_and_file_anon_mremap_dontunmap: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_va_mremap.so");
    let (_, guest_src_base) = output("tier3_va_mremap_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_va_mremap_bin");
    let (_, store_dir) = output("tier3_va_mremap_store");
    let (_, empty_dir) = output("tier3_va_mremap_empty");
    let (_, tar_base) = output("tier3_va_mremap_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        store_dir.clone(),
        empty_dir.clone(),
        tar_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

__attribute__((noreturn)) void _start(void) {
    const uint64_t gib = 1ULL << 30;
    const uint64_t va_limit = 0x4000000000ULL;
    const uint64_t pg = 65536ULL; /* compatible with both 4 KiB and 16 KiB hosts */

    /* 0. Spray 256 small (64 KiB) non-MAP_FIXED advisory hints every 512 MiB across
     *    [32 GiB, 160 GiB) (matching V8 GetRandomMmapAddr() across multiple Worker isolates).
     *    Small advisory hints must not fragment the 160 GiB large-cage zone [32 GiB, 192 GiB),
     *    so all subsequent 16-32 GiB cages still succeed cleanly. */
    for (uint64_t i = 0; i < 256; i++) {
        uint64_t hint = (32ULL * gib) + i * (512ULL << 20);
        long s = sc6(222, (long)hint, (long)pg, 3 /* RW */, 0x22 /* PRIVATE|ANON */, -1, 0);
        if (s < 0 || (uint64_t)s + pg > va_limit) sc6(94, 9, 0, 0, 0, 0, 0);
    }

    /* 1. Multi-GiB Chromium/Electron/V8/PartitionAlloc/Oilpan-style VA reservations:
     *    - 32 GiB PartitionAlloc pool with mid-arena advisory hint must be 32 GiB-aligned.
     *    - 16 GiB pool + 68 GiB V8 Sandbox + 1 GiB mid-arena advisory hint (0x2d_0000_0000)
     *      must not fragment [32 GiB, 192 GiB), leaving a contiguous 32 GiB Oilpan CagedHeap. */
    long pa32 = sc6(222, (long)(0x2000000000ULL), (long)(32ULL * gib), 0 /* PROT_NONE */,
                    0x4022 /* PRIVATE|ANON|NORESERVE */, -1, 0);
    if (pa32 < 0 || (uint64_t)pa32 + 32ULL * gib > va_limit) sc6(94, 10, 0, 0, 0, 0, 0);
    if (((uint64_t)pa32 & (32ULL * gib - 1ULL)) != 0) sc6(94, 11, 0, 0, 0, 0, 0);

    long pa16 = sc6(222, (long)(0x24019e2000ULL), (long)(16ULL * gib), 0, 0x4022, -1, 0);
    if (pa16 < 0 || (uint64_t)pa16 + 16ULL * gib > va_limit) sc6(94, 12, 0, 0, 0, 0, 0);
    if (((uint64_t)pa16 & (16ULL * gib - 1ULL)) != 0) sc6(94, 13, 0, 0, 0, 0, 0);

    long pin1 = sc6(222, (long)(0x2d00000000ULL), (long)(1ULL * gib), 0, 0x4022, -1, 0);
    if (pin1 < 0 || (uint64_t)pin1 + 1ULL * gib > va_limit) sc6(94, 14, 0, 0, 0, 0, 0);

    long v8sb = sc6(222, 0, (long)(68ULL * gib - pg), 0, 0x4022, -1, 0);
    if (v8sb < 0 || (uint64_t)v8sb + (68ULL * gib - pg) > va_limit) sc6(94, 15, 0, 0, 0, 0, 0);
    /* Trim V8 sandbox prefix to exercise g_free_va coalescing without letting small maps nibble it. */
    if (sc6(215, v8sb, (long)(4ULL * gib - pg), 0, 0, 0, 0) != 0) sc6(94, 16, 0, 0, 0, 0, 0);

    long oilpan = sc6(222, (long)(0x1400000000ULL), (long)(32ULL * gib), 0, 0x4022, -1, 0);
    if (oilpan < 0 || (uint64_t)oilpan + 32ULL * gib > va_limit) sc6(94, 17, 0, 0, 0, 0, 0);
    if (((uint64_t)oilpan & (32ULL * gib - 1ULL)) != 0) sc6(94, 18, 0, 0, 0, 0, 0);

    /* Free and test unaligned multi-GiB gap fallback (exercises record_maps_gap_candidate). */
    if (sc6(215, oilpan, (long)(32ULL * gib), 0, 0, 0, 0) != 0) sc6(94, 19, 0, 0, 0, 0, 0);
    long oilpan2 = sc6(222, 0, (long)(32ULL * gib - pg), 0, 0x4022, -1, 0);
    if (oilpan2 < 0 || (uint64_t)oilpan2 + (32ULL * gib - pg) > va_limit) sc6(94, 34, 0, 0, 0, 0, 0);

    /* 2. MREMAP_DONTUNMAP on VA_FLAG_FILE_ANON (private PROT_EXEC file mapping):
     *    must preserve old_addr intact AND duplicate executable code to dst. */
    const char path[] = "/code.bin";
    long fd = sc6(56 /* SYS_openat */, -100 /* AT_FDCWD */, (long)path, 0 /* O_RDONLY */, 0, 0, 0);
    if (fd < 0) sc6(94, 20, 0, 0, 0, 0, 0);
    long code_src = sc6(222, 0, (long)pg, 5 /* PROT_READ|PROT_EXEC */, 2 /* MAP_PRIVATE */, fd, 0);
    sc6(57 /* SYS_close */, fd, 0, 0, 0, 0, 0);
    if (code_src < 0) sc6(94, 21, 0, 0, 0, 0, 0);

    long code_dst_res = sc6(222, 0, (long)pg, 0 /* PROT_NONE */, 0x22, -1, 0);
    if (code_dst_res < 0) sc6(94, 22, 0, 0, 0, 0, 0);

    /* MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP = 7 */
    /* Overlapping MREMAP_FIXED must be rejected with -EINVAL (-22). */
    if (sc6(216 /* SYS_mremap */, code_src, (long)pg, (long)pg, 7, code_src, 0) != -22) {
        sc6(94, 26, 0, 0, 0, 0, 0);
    }
    long remapped = sc6(216 /* SYS_mremap */, code_src, (long)pg, (long)pg, 7, code_dst_res, 0);
    if (remapped != code_dst_res) sc6(94, 23, 0, 0, 0, 0, 0);

    uint64_t w_old = *(volatile uint64_t *)(uintptr_t)code_src;
    uint64_t w_new = *(volatile uint64_t *)(uintptr_t)remapped;
    if (w_old == 0 || w_old != w_new) sc6(94, 24, 0, 0, 0, 0, 0);
    int (*fn_old)(void) = (int (*)(void))(uintptr_t)code_src;
    int (*fn_new)(void) = (int (*)(void))(uintptr_t)remapped;
    if (fn_old() != 42 || fn_new() != 42) sc6(94, 25, 0, 0, 0, 0, 0);

    /* Non-fixed MREMAP_MAYMOVE | MREMAP_DONTUNMAP = 5 must also preserve old_addr and execute. */
    long remapped2 = sc6(216, code_src, (long)pg, (long)pg, 5, 0, 0);
    if (remapped2 < 0 || remapped2 == code_src) sc6(94, 27, 0, 0, 0, 0, 0);
    if (*(volatile uint64_t *)(uintptr_t)code_src != w_old) sc6(94, 28, 0, 0, 0, 0, 0);
    int (*fn_new2)(void) = (int (*)(void))(uintptr_t)remapped2;
    if (fn_new2() != 42) sc6(94, 29, 0, 0, 0, 0, 0);

    /* 3. Genuine anonymous MREMAP_DONTUNMAP must still move pages and zero-fill old_addr. */
    long anon_src = sc6(222, 0, (long)pg, 3 /* RW */, 0x22, -1, 0);
    long anon_dst_res = sc6(222, 0, (long)pg, 0, 0x22, -1, 0);
    if (anon_src < 0 || anon_dst_res < 0) sc6(94, 30, 0, 0, 0, 0, 0);
    *(volatile uint64_t *)(uintptr_t)anon_src = 0xfeedfacecafebeefULL;
    long anon_remapped = sc6(216, anon_src, (long)pg, (long)pg, 7, anon_dst_res, 0);
    if (anon_remapped != anon_dst_res) sc6(94, 31, 0, 0, 0, 0, 0);
    if (*(volatile uint64_t *)(uintptr_t)anon_remapped != 0xfeedfacecafebeefULL) {
        sc6(94, 32, 0, 0, 0, 0, 0);
    }
    if (*(volatile uint64_t *)(uintptr_t)anon_src != 0) sc6(94, 33, 0, 0, 0, 0, 0);

    const char ok[] = "va_cages_and_mremap_dontunmap_ok\n";
    sc6(64, 1, (long)ok, (long)(sizeof(ok) - 1), 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    compile_freestanding_pie(
        &cc,
        &[],
        &[&guest_src_path],
        &guest_bin_path,
        "tier 3 va cages and mremap guest",
    );

    let _ = std::fs::remove_dir_all(&store_dir);
    create_empty_rootfs_tar(&empty_dir, &tar_path);
    appine_kernel::import_rootfs(&store_dir, &tar_path).unwrap();
    let guest_bytes = std::fs::read(&guest_bin_path).unwrap();
    appine_kernel::write_file(
        &store_dir,
        "/tier3_va_mremap_bin",
        &guest_bytes,
        0o755,
        true,
        0,
        0,
    )
    .unwrap();
    // Write a 64 KiB file containing ARM64 `mov w0, #42; ret` (0x52800540, 0xd65f03c0).
    let mut code_file = vec![0u8; 65536];
    code_file[0..4].copy_from_slice(&0x5280_0540u32.to_le_bytes());
    code_file[4..8].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    appine_kernel::write_file(&store_dir, "/code.bin", &code_file, 0o755, true, 0, 0).unwrap();

    // Run both with default Fast-SVC and with APPINE_NATIVE_FAST_SVC=0 (which exercises
    // BOOT_MAP_FLAG_DIRECT / BOOT_MAP_FLAG_EXEC_MEMFD zero-copy boot segment mapping).
    for fast_svc in ["1", "0"] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--rootfs"])
            .arg(&store_dir)
            .args(["--tier", "3", "--native-guest"])
            .arg(&helper_path)
            .args([
                "--env",
                "APPINE_NATIVE_EXEC=1",
                "--env",
                &format!("APPINE_NATIVE_FAST_SVC={fast_svc}"),
                "/tier3_va_mremap_bin",
            ])
            .output()
            .unwrap_or_else(|e| panic!("failed to run tier 3 va/mremap guest: {e}"));
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier3 va/mremap (fast_svc={fast_svc}) failed: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert_eq!(stdout(&out), "va_cages_and_mremap_dontunmap_ok\n");
        assert!(
            !stderr(&out).contains("appine: internal error"),
            "unexpected internal error in stderr: {}",
            stderr(&out)
        );
    }
}

#[test]
fn tier3_blocking_kick_races_and_local_mincore_msync() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_blocking_kick_races_and_local_mincore_msync: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_kick_race.so");
    let (_, guest_src_base) = output("tier3_kick_race_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_kick_race_bin");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static long spawn_thread(void *stack_top, void (*fn)(void *), void *arg) {
    /* CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD */
    unsigned long flags = 0x00010f00UL;
    unsigned long sp = ((unsigned long)stack_top & ~15UL) - 16UL;
    ((unsigned long *)sp)[0] = (unsigned long)fn;
    ((unsigned long *)sp)[1] = (unsigned long)arg;
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)sp;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = 220; /* SYS_clone */
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "ldp x9, x0, [sp], #16\n"
        "blr x9\n"
        "mov x8, #93\n"
        "mov x0, #0\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0), "+r"(x1)
        : "r"(x2), "r"(x3), "r"(x4), "r"(x8)
        : "x9", "x30", "memory", "cc");
    return x0;
}

struct k_sigaction {
    void (*handler)(int);
    unsigned long flags;
    void (*restorer)(void);
    unsigned long mask;
};

struct k_timespec {
    long tv_sec;
    long tv_nsec;
};

static volatile uint32_t g_sig_count = 0;
static volatile uint32_t g_worker_stop = 0;
static volatile uint32_t g_futex_word = 0;
static volatile int32_t g_worker_tid = 0;

static void sigusr1_handler(int sig) {
    (void)sig;
    __atomic_fetch_add(&g_sig_count, 1u, __ATOMIC_RELAXED);
}

static void sig_worker(void *arg) {
    (void)arg;
    __atomic_store_n(&g_worker_tid, (int32_t)sc6(178, 0, 0, 0, 0, 0, 0), __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_worker_stop, __ATOMIC_ACQUIRE) == 0) {
        /* Unbounded FUTEX_WAIT_PRIVATE: interrupted by SIGUSR1 with SA_RESTART, or woken on stop */
        sc6(98, (long)&g_futex_word, 128 /* FUTEX_WAIT_PRIVATE */, 0, 0, 0, 0);
    }
    sc6(93 /* SYS_exit */, 0, 0, 0, 0, 0, 0);
}

static void park_futex_worker(void *arg) {
    volatile uint32_t *ready = (volatile uint32_t *)arg;
    static uint32_t never_woken = 0;
    __atomic_fetch_add(ready, 1u, __ATOMIC_RELEASE);
    for (;;) {
        sc6(98, (long)&never_woken, 128 /* FUTEX_WAIT_PRIVATE */, 0, 0, 0, 0);
    }
}

static void park_sleep_worker(void *arg) {
    volatile uint32_t *ready = (volatile uint32_t *)arg;
    struct k_timespec ts = { 60, 0 };
    __atomic_fetch_add(ready, 1u, __ATOMIC_RELEASE);
    for (;;) {
        sc6(101 /* SYS_nanosleep */, (long)&ts, 0, 0, 0, 0, 0);
    }
}

static uint8_t g_stack0[65536] __attribute__((aligned(16)));
static uint8_t g_stack1[65536] __attribute__((aligned(16)));

static void fail(int code) {
    sc6(94, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

void _start(void) {
    /* 1. Hammer SIGUSR1 (SA_RESTART) against a thread looping in unbounded FUTEX_WAIT_PRIVATE. */
    struct k_sigaction sa;
    sa.handler = sigusr1_handler;
    sa.flags = 0x10000000UL; /* SA_RESTART */
    sa.restorer = 0;
    sa.mask = 0;
    if (sc6(134 /* SYS_rt_sigaction */, 10 /* SIGUSR1 */, (long)&sa, 0, 8, 0, 0) != 0) {
        fail(10);
    }

    long pid = sc6(172 /* SYS_getpid */, 0, 0, 0, 0, 0, 0);
    if (spawn_thread(g_stack0 + sizeof(g_stack0), sig_worker, 0) <= 0) {
        fail(11);
    }
    int32_t wtid = 0;
    while ((wtid = __atomic_load_n(&g_worker_tid, __ATOMIC_ACQUIRE)) == 0) {
        sc6(124 /* SYS_sched_yield */, 0, 0, 0, 0, 0, 0);
    }
    for (int i = 0; i < 60; i++) {
        uint32_t before = __atomic_load_n(&g_sig_count, __ATOMIC_ACQUIRE);
        if (sc6(131 /* SYS_tgkill */, pid, wtid, 10 /* SIGUSR1 */, 0, 0, 0) != 0) {
            fail(12);
        }
        while (__atomic_load_n(&g_sig_count, __ATOMIC_ACQUIRE) == before) {
            sc6(124 /* SYS_sched_yield */, 0, 0, 0, 0, 0, 0);
        }
    }
    __atomic_store_n(&g_worker_stop, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_futex_word, 1u, __ATOMIC_RELEASE);
    sc6(98, (long)&g_futex_word, 129 /* FUTEX_WAKE_PRIVATE */, 1, 0, 0, 0);

    /* 2. Repeatedly fork children that spawn threads racing into unbounded FUTEX_WAIT_PRIVATE and
     *    nanosleep, then immediately exit_group(0) — matching Go/runc teardown. */
    for (int iter = 0; iter < 30; iter++) {
        long child = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (child < 0) fail(20);
        if (child == 0) {
            static volatile uint32_t ready = 0;
            ready = 0;
            if (spawn_thread(g_stack0 + sizeof(g_stack0), park_futex_worker, (void *)&ready) <= 0) {
                fail(21);
            }
            if (spawn_thread(g_stack1 + sizeof(g_stack1), park_sleep_worker, (void *)&ready) <= 0) {
                fail(22);
            }
            /* Alternate waiting for both workers vs exiting immediately mid-startup/mid-entry. */
            if ((iter & 1) == 0) {
                while (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) < 2u) {
                    sc6(124 /* SYS_sched_yield */, 0, 0, 0, 0, 0, 0);
                }
            }
            sc6(94 /* SYS_exit_group */, 0, 0, 0, 0, 0, 0);
        }
        int status = -1;
        long w = sc6(260 /* SYS_wait4 */, child, (long)&status, 0, 0, 0, 0);
        if (w != child || status != 0) {
            fail(23);
        }
    }

    /* 3. Verify helper-local mincore(232) and msync(227) on anon guest memory and boundary checks. */
    long page = sc6(222 /* SYS_mmap */, 0, 16384, 3 /* RW */, 0x22 /* PRIVATE|ANON */, -1, 0);
    if (page < 0 || (unsigned long)page >= (1UL << 38)) fail(30);
    *(volatile uint32_t *)page = 0x12345678u;
    uint8_t vec[4] = { 0xaa, 0xaa, 0xaa, 0xaa };
    if (sc6(232 /* SYS_mincore */, page, 4096, (long)vec, 0, 0, 0) != 0) fail(31);
    if ((vec[0] & 1u) != 1u) fail(32);
    /* Zero-length mincore succeeds; unaligned addr returns -EINVAL. */
    if (sc6(232, page, 0, 0, 0, 0, 0) != 0) fail(33);
    if (sc6(232, page + 1, 4096, (long)vec, 0, 0, 0) != -22 /* -EINVAL */) fail(34);
    /* Probing >= 256 GiB or helper SIGRET_STUB_VA (0x3ff8000000) must fail with -ENOMEM. */
    if (sc6(232, (long)(1UL << 38), 4096, (long)vec, 0, 0, 0) != -12 /* -ENOMEM */) fail(35);
    if (sc6(232, (long)0x3ff8000000UL, 4096, (long)vec, 0, 0, 0) != -12 /* -ENOMEM */) fail(36);
    /* Output vec >= 256 GiB must fail with -EFAULT. */
    if (sc6(232, page, 4096, (long)(1UL << 38), 0, 0, 0) != -14 /* -EFAULT */) fail(37);
    /* msync(MS_SYNC) on mapped page succeeds; MS_ASYNC|MS_SYNC returns -EINVAL; >= 256 GiB or
     * helper SIGRET_STUB_VA returns -ENOMEM. */
    if (sc6(227 /* SYS_msync */, page, 4096, 4 /* MS_SYNC */, 0, 0, 0) != 0) fail(38);
    if (sc6(227, page, 4096, 5 /* MS_ASYNC|MS_SYNC */, 0, 0, 0) != -22 /* -EINVAL */) fail(39);
    if (sc6(227, (long)(1UL << 38), 4096, 4, 0, 0, 0) != -12 /* -ENOMEM */) fail(40);
    if (sc6(227, (long)0x3ff8000000UL, 4096, 4, 0, 0, 0) != -12 /* -ENOMEM */) fail(41);
    if (sc6(215 /* SYS_munmap */, page, 16384, 0, 0, 0, 0) != 0) fail(42);
    /* Unmapped guest page returns -ENOMEM. */
    if (sc6(232, page, 4096, (long)vec, 0, 0, 0) != -12 /* -ENOMEM */) fail(43);

    static const char ok[] = "kick_and_exit_group_ok\n";
    sc6(64 /* SYS_write */, 1, (long)ok, sizeof(ok) - 1, 0, 0, 0);
    sc6(94 /* SYS_exit_group */, 0, 0, 0, 0, 0, 0);
}
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    compile_freestanding_pie(
        &cc,
        &["-mno-outline-atomics"],
        &[&guest_src_path],
        &guest_bin_path,
        "tier3 kick race guest",
    );

    for fast_svc in ["1", "0"] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", "3", "--native-guest"])
            .arg(&helper_path)
            .args([
                "--env",
                "APPINE_NATIVE_EXEC=1",
                "--env",
                &format!("APPINE_NATIVE_FAST_SVC={fast_svc}"),
            ])
            .arg(&guest_bin_path)
            .output()
            .unwrap_or_else(|e| panic!("failed to run tier3 kick race guest: {e}"));
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier3 kick race (fast_svc={fast_svc}) failed: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert_eq!(stdout(&out), "kick_and_exit_group_ok\n");
        assert!(
            !stderr(&out).contains("appine: internal error"),
            "unexpected internal error in stderr: {}",
            stderr(&out)
        );
    }
}

#[test]
fn tier3_auto_routing_cross_tier_exec_and_max_procs_fallback() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_auto_routing_cross_tier_exec_and_max_procs_fallback: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_auto_max_procs.so");
    let (_, guest_src_base) = output("tier3_auto_max_procs_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_auto_max_procs_bin");
    let (_, store_dir) = output("tier3_auto_max_procs_store");
    let (_, empty_dir) = output("tier3_auto_max_procs_empty");
    let (_, tar_base) = output("tier3_auto_max_procs_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        store_dir.clone(),
        empty_dir.clone(),
        tar_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

__attribute__((noreturn)) static void fail(int code) {
    sc6(94 /* SYS_exit_group */, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static int streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static void fmt_dec(long v, char *buf) {
    char tmp[24];
    int n = 0;
    if (v <= 0) {
        buf[0] = '0';
        buf[1] = '\0';
        return;
    }
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (int i = 0; i < n; i++) buf[i] = tmp[n - 1 - i];
    buf[n] = '\0';
}

static long parse_dec(const char *s) {
    long v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s - '0');
        s++;
    }
    return v;
}

static int is_native_va(void) {
    volatile uint64_t sp_anchor = 0;
    uint64_t pc = (uint64_t)(uintptr_t)&is_native_va;
    uint64_t sp = (uint64_t)(uintptr_t)&sp_anchor;
    const uint64_t limit = 0x4000000000ULL;
    return pc < limit && sp < limit;
}

static void run_wave(char **envp, int count, int expect_native, int expect_dbt, int err_base) {
    int rep_pipe[2] = { -1, -1 };
    int go_pipe[2] = { -1, -1 };
    if (sc6(59 /* SYS_pipe2 */, (long)rep_pipe, 0, 0, 0, 0, 0) != 0) fail(err_base + 1);
    if (sc6(59 /* SYS_pipe2 */, (long)go_pipe, 0, 0, 0, 0, 0) != 0) fail(err_base + 2);

    long pids[8];
    for (int i = 0; i < count; i++) {
        long child = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (child < 0) fail(err_base + 3);
        if (child == 0) {
            sc6(57 /* SYS_close */, rep_pipe[0], 0, 0, 0, 0, 0);
            sc6(57 /* SYS_close */, go_pipe[1], 0, 0, 0, 0, 0);
            if (sc6(24 /* SYS_dup3 */, rep_pipe[1], 10, 0, 0, 0, 0) != 10) fail(err_base + 4);
            if (sc6(24 /* SYS_dup3 */, go_pipe[0], 11, 0, 0, 0, 0) != 11) fail(err_base + 5);
            sc6(57 /* SYS_close */, rep_pipe[1], 0, 0, 0, 0, 0);
            sc6(57 /* SYS_close */, go_pipe[0], 0, 0, 0, 0, 0);
            char *argv_w[3];
            argv_w[0] = "/heavy_worker";
            argv_w[1] = "slot_worker";
            argv_w[2] = 0;
            sc6(221 /* SYS_execve */, (long)argv_w[0], (long)argv_w, (long)envp, 0, 0, 0);
            fail(err_base + 6);
        }
        pids[i] = child;
    }

    sc6(57 /* SYS_close */, rep_pipe[1], 0, 0, 0, 0, 0);
    sc6(57 /* SYS_close */, go_pipe[0], 0, 0, 0, 0, 0);

    int native_cnt = 0;
    int dbt_cnt = 0;
    int got = 0;
    while (got < count) {
        char c = 0;
        long r = sc6(63 /* SYS_read */, rep_pipe[0], (long)&c, 1, 0, 0, 0);
        if (r != 1) fail(err_base + 7);
        if (c == 'N') native_cnt++;
        else if (c == 'D') dbt_cnt++;
        else fail(err_base + 8);
        got++;
    }

    sc6(57 /* SYS_close */, go_pipe[1], 0, 0, 0, 0, 0);
    sc6(57 /* SYS_close */, rep_pipe[0], 0, 0, 0, 0, 0);

    for (int i = 0; i < count; i++) {
        int status = -1;
        long w = sc6(260 /* SYS_wait4 */, pids[i], (long)&status, 0, 0, 0, 0);
        if (w != pids[i] || status != 0) fail(err_base + 9);
    }

    if (native_cnt != expect_native || dbt_cnt != expect_dbt) {
        fail(err_base + 10 + native_cnt);
    }
}

__attribute__((noreturn)) void _start_c(long *stack) {
    long argc = stack[0];
    char **argv = (char **)&stack[1];
    char **envp = &argv[argc + 1];
    const char *mode = argc >= 2 ? argv[1] : "root";

    if (streq(mode, "root")) {
        /* 1. Under APPINE_NATIVE_EXEC=auto, /bin/sh stays in Tier 1 DBT (>= 256 GiB). */
        if (is_native_va()) fail(10);

        /* 2. Cross-tier parent/child & in-place execve transitions:
         *    DBT(/bin/sh) -fork+exec-> Native(/heavy_worker)
         *                 -fork+exec-> DBT(/bin/sh)
         *                 -exec->      Native(/heavy_worker)
         *                 -exec->      DBT(/bin/sh) */
        char pid_buf[24];
        fmt_dec(sc6(172 /* SYS_getpid */, 0, 0, 0, 0, 0, 0), pid_buf);
        long child = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (child < 0) fail(11);
        if (child == 0) {
            char *argv_c[4] = { "/heavy_worker", "from_dbt", pid_buf, 0 };
            sc6(221 /* SYS_execve */, (long)"/heavy_worker", (long)argv_c, (long)envp, 0, 0, 0);
            fail(12);
        }
        int status = -1;
        if (sc6(260 /* SYS_wait4 */, child, (long)&status, 0, 0, 0, 0) != child || status != 0) {
            int code = (status >> 8) & 0xff;
            fail(code ? code : 13);
        }

        /* 3. Pool saturation under APPINE_NATIVE_MAX_PROCS=2: 6 concurrent workers yield
         *    exactly 2 native + 4 DBT fallback without deadlock; immediate wave 2 gets 2/2
         *    native slots back (zero slot leaks and zero post-wait4 slot lag). */
        run_wave(envp, 6, 2, 4, 40);
        run_wave(envp, 2, 2, 0, 70);

        static const char ok[] = "auto_and_max_procs_ok\n";
        sc6(64 /* SYS_write */, 1, (long)ok, sizeof(ok) - 1, 0, 0, 0);
        sc6(94 /* SYS_exit_group */, 0, 0, 0, 0, 0, 0);
        __builtin_unreachable();
    }

    if (streq(mode, "from_dbt")) {
        if (!is_native_va()) fail(20);
        long expected_ppid = argc >= 3 ? parse_dec(argv[2]) : -1;
        if (sc6(173 /* SYS_getppid */, 0, 0, 0, 0, 0, 0) != expected_ppid) fail(21);

        char pid_buf[24];
        fmt_dec(sc6(172 /* SYS_getpid */, 0, 0, 0, 0, 0, 0), pid_buf);
        long grand = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (grand < 0) fail(22);
        if (grand == 0) {
            char *argv_g[4] = { "/bin/sh", "from_native", pid_buf, 0 };
            sc6(221 /* SYS_execve */, (long)"/bin/sh", (long)argv_g, (long)envp, 0, 0, 0);
            fail(23);
        }
        int status = -1;
        if (sc6(260 /* SYS_wait4 */, grand, (long)&status, 0, 0, 0, 0) != grand || status != 0) {
            int code = (status >> 8) & 0xff;
            fail(code ? code : 24);
        }
        sc6(94 /* SYS_exit_group */, 0, 0, 0, 0, 0, 0);
        __builtin_unreachable();
    }

    if (streq(mode, "from_native")) {
        if (is_native_va()) fail(25);
        long expected_ppid = argc >= 3 ? parse_dec(argv[2]) : -1;
        if (sc6(173 /* SYS_getppid */, 0, 0, 0, 0, 0, 0) != expected_ppid) fail(26);

        char pid_buf[24];
        fmt_dec(sc6(172 /* SYS_getpid */, 0, 0, 0, 0, 0, 0), pid_buf);
        char *argv_n[4] = { "/heavy_worker", "inplace_to_native", pid_buf, 0 };
        sc6(221 /* SYS_execve */, (long)"/heavy_worker", (long)argv_n, (long)envp, 0, 0, 0);
        fail(27);
    }

    if (streq(mode, "inplace_to_native")) {
        if (!is_native_va()) fail(28);
        long expected_pid = argc >= 3 ? parse_dec(argv[2]) : -1;
        if (sc6(172 /* SYS_getpid */, 0, 0, 0, 0, 0, 0) != expected_pid) fail(29);

        char pid_buf[24];
        fmt_dec(expected_pid, pid_buf);
        char *argv_d[4] = { "/bin/sh", "inplace_to_dbt", pid_buf, 0 };
        sc6(221 /* SYS_execve */, (long)"/bin/sh", (long)argv_d, (long)envp, 0, 0, 0);
        fail(30);
    }

    if (streq(mode, "inplace_to_dbt")) {
        if (is_native_va()) fail(31);
        long expected_pid = argc >= 3 ? parse_dec(argv[2]) : -1;
        if (sc6(172 /* SYS_getpid */, 0, 0, 0, 0, 0, 0) != expected_pid) fail(32);
        sc6(94 /* SYS_exit_group */, 0, 0, 0, 0, 0, 0);
        __builtin_unreachable();
    }

    if (streq(mode, "slot_worker")) {
        char c = is_native_va() ? 'N' : 'D';
        if (sc6(64 /* SYS_write */, 10, (long)&c, 1, 0, 0, 0) != 1) fail(35);
        char sink = 0;
        (void)sc6(63 /* SYS_read */, 11, (long)&sink, 1, 0, 0, 0);
        sc6(94 /* SYS_exit_group */, 0, 0, 0, 0, 0, 0);
        __builtin_unreachable();
    }

    fail(99);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  b _start_c\n"
);
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    compile_freestanding_pie(
        &cc,
        &[],
        &[&guest_src_path],
        &guest_bin_path,
        "tier3 auto/max_procs guest",
    );

    let _ = std::fs::remove_dir_all(&store_dir);
    create_empty_rootfs_tar(&empty_dir, &tar_path);
    appine_kernel::import_rootfs(&store_dir, &tar_path).unwrap();
    let guest_bytes = std::fs::read(&guest_bin_path).unwrap();
    appine_kernel::write_file(&store_dir, "/bin/sh", &guest_bytes, 0o755, true, 0, 0).unwrap();
    appine_kernel::write_file(&store_dir, "/heavy_worker", &guest_bytes, 0o755, true, 0, 0)
        .unwrap();

    for (fast_svc, zygote) in [("1", "1"), ("0", "1"), ("1", "0")] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--rootfs"])
            .arg(&store_dir)
            .args(["--tier", "3", "--native-guest"])
            .arg(&helper_path)
            .args([
                "--env",
                "APPINE_NATIVE_EXEC=auto",
                "--env",
                "APPINE_NATIVE_MAX_PROCS=2",
                "--env",
                &format!("APPINE_NATIVE_FAST_SVC={fast_svc}"),
                "--env",
                &format!("APPINE_NATIVE_ZYGOTE={zygote}"),
                "/bin/sh",
                "root",
            ])
            .output()
            .unwrap_or_else(|e| panic!("failed to run tier3 auto/max_procs guest: {e}"));
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier3 auto/max_procs (fast_svc={fast_svc}, zygote={zygote}) failed: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert_eq!(stdout(&out), "auto_and_max_procs_ok\n");
        assert!(
            !stderr(&out).contains("appine: internal error"),
            "unexpected internal error in stderr: {}",
            stderr(&out)
        );
    }
}

fn compile_guest_c(
    cc: &str,
    name: &str,
    extra_flags: &[&str],
    src: &str,
    temps: &mut Vec<PathBuf>,
) -> PathBuf {
    let (_, base) = output(name);
    let src_path = base.with_extension("c");
    let bin_path = base.with_extension("bin");
    temps.push(src_path.clone());
    temps.push(bin_path.clone());
    std::fs::write(&src_path, src).unwrap();
    compile_freestanding_pie(cc, extra_flags, &[&src_path], &bin_path, name);
    bin_path
}

fn init_empty_rootfs_store(prefix: &str, temps: &mut Vec<PathBuf>) -> PathBuf {
    let (_, store_dir) = output(&format!("{prefix}_store"));
    let (_, empty_dir) = output(&format!("{prefix}_empty"));
    let (_, tar_base) = output(&format!("{prefix}_tar"));
    let tar_path = tar_base.with_extension("tar.gz");
    temps.push(store_dir.clone());
    temps.push(empty_dir.clone());
    temps.push(tar_path.clone());
    let _ = std::fs::remove_dir_all(&store_dir);
    create_empty_rootfs_tar(&empty_dir, &tar_path);
    appine_kernel::import_rootfs(&store_dir, &tar_path).unwrap();
    store_dir
}

fn run_tier3_rootfs_expect_ok(
    store_dir: &Path,
    helper_path: &Path,
    guest_path: &str,
    expected_stdout: &str,
    label: &str,
) {
    for fast_svc in ["1", "0"] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--rootfs"])
            .arg(store_dir)
            .args(["--tier", "3", "--native-guest"])
            .arg(helper_path)
            .args([
                "--env",
                "APPINE_NATIVE_EXEC=1",
                "--env",
                &format!("APPINE_NATIVE_FAST_SVC={fast_svc}"),
                guest_path,
            ])
            .output()
            .unwrap_or_else(|e| panic!("failed to run {label}: {e}"));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label} (fast_svc={fast_svc}) failed: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert_eq!(stdout(&out), expected_stdout);
        assert!(
            !stderr(&out).contains("appine: internal error"),
            "unexpected internal error in stderr: {}",
            stderr(&out)
        );
    }
}

fn proc_pid_dirs() -> Vec<(String, PathBuf)> {
    let mut dirs = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for ent in entries.flatten() {
            let pid = ent.file_name().to_string_lossy().into_owned();
            if pid.bytes().all(|b| b.is_ascii_digit()) {
                dirs.push((pid, ent.path()));
            }
        }
    }
    dirs
}

#[test]
fn tier3_cache_coherence_exec_overwrite_and_overlay_shared_map_fork() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_cache_coherence_exec_overwrite_and_overlay_shared_map_fork: no C compiler found"
        );
        return;
    };

    let mut temps = Vec::new();
    let (_, helper_path) = output("libappine_native_guest_cache_coherence.so");
    temps.push(helper_path.clone());
    build_native_guest_helper(&cc, &helper_path);

    let exit_prog_src = |code: u8| {
        format!(
            r#"
__attribute__((noreturn)) void _start(void) {{
    register long x8 __asm__("x8") = 94; /* SYS_exit_group */
    register long x0 __asm__("x0") = {code};
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    __builtin_unreachable();
}}
"#
        )
    };
    let prog1_bin_path = compile_guest_c(
        &cc,
        "tier3_cache_coherence_prog1",
        &[],
        &exit_prog_src(11),
        &mut temps,
    );
    let prog2_bin_path = compile_guest_c(
        &cc,
        "tier3_cache_coherence_prog2",
        &[],
        &exit_prog_src(22),
        &mut temps,
    );

    const DRIVER_SRC: &str = r#"
#include <stdint.h>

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

__attribute__((noreturn)) static void fail(int code) {
    sc6(94 /* SYS_exit_group */, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static void copy_file(const char *src, const char *dst, int mode, int err_base) {
    long in_fd = sc6(56 /* SYS_openat */, -100, (long)src, 0 /* O_RDONLY */, 0, 0, 0);
    if (in_fd < 0) fail(err_base + 1);
    long out_fd = sc6(56 /* SYS_openat */, -100, (long)dst,
                      1 | 0x40 | 0x200 /* O_WRONLY|O_CREAT|O_TRUNC */, mode, 0, 0);
    if (out_fd < 0) fail(err_base + 2);
    static uint8_t buf[16384];
    for (;;) {
        long n = sc6(63 /* SYS_read */, in_fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n < 0) fail(err_base + 3);
        if (n == 0) break;
        long off = 0;
        while (off < n) {
            long w = sc6(64 /* SYS_write */, out_fd, (long)(buf + off), n - off, 0, 0, 0);
            if (w <= 0) fail(err_base + 4);
            off += w;
        }
    }
    sc6(57 /* SYS_close */, in_fd, 0, 0, 0, 0, 0);
    sc6(57 /* SYS_close */, out_fd, 0, 0, 0, 0, 0);
}

static int run_prog(const char *path, char **envp, int err_base) {
    long child = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
    if (child < 0) fail(err_base + 1);
    if (child == 0) {
        char *argv_c[2] = { (char *)path, 0 };
        sc6(221 /* SYS_execve */, (long)path, (long)argv_c, (long)envp, 0, 0, 0);
        sc6(94, 99, 0, 0, 0, 0, 0);
    }
    int status = -1;
    if (sc6(260 /* SYS_wait4 */, child, (long)&status, 0, 0, 0, 0) != child) fail(err_base + 2);
    if ((status & 0x7f) != 0) fail(err_base + 3);
    return (status >> 8) & 0xff;
}

static int call_mapped_lib(const char *path, int err_base) {
    long fd = sc6(56 /* SYS_openat */, -100, (long)path, 0 /* O_RDONLY */, 0, 0, 0);
    if (fd < 0) fail(err_base + 1);
    long p = sc6(222 /* SYS_mmap */, 0, 65536, 5 /* PROT_READ|PROT_EXEC */, 2 /* MAP_PRIVATE */, fd, 0);
    sc6(57 /* SYS_close */, fd, 0, 0, 0, 0, 0);
    if (p < 0) fail(err_base + 2);
    int (*fn)(void) = (int (*)(void))(uintptr_t)p;
    int val = fn();
    if (sc6(215 /* SYS_munmap */, p, 65536, 0, 0, 0, 0) != 0) fail(err_base + 3);
    return val;
}

struct k_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t __pad1;
    int64_t  st_size;
    int32_t  st_blksize;
    int32_t  __pad2;
    int64_t  st_blocks;
    int64_t  st_atime;
    int64_t  st_atime_nsec;
    int64_t  st_mtime;
    int64_t  st_mtime_nsec;
    int64_t  st_ctime;
    int64_t  st_ctime_nsec;
    uint32_t __unused[2];
};

static volatile uint32_t g_fork_stop = 0;
static volatile uint32_t g_fork_done = 0;
static volatile uint32_t g_fork_count = 0;
static uint8_t g_fork_stack[65536] __attribute__((aligned(16)));

static void fork_spinner(void) {
    while (__atomic_load_n(&g_fork_stop, __ATOMIC_ACQUIRE) == 0) {
        long c = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (c == 0) {
            sc6(94 /* SYS_exit_group */, 0, 0, 0, 0, 0, 0);
        }
        if (c > 0) {
            int st = -1;
            sc6(260 /* SYS_wait4 */, c, (long)&st, 0, 0, 0, 0);
            __atomic_fetch_add(&g_fork_count, 1u, __ATOMIC_RELEASE);
        }
    }
    __atomic_store_n(&g_fork_done, 1u, __ATOMIC_RELEASE);
    sc6(93 /* SYS_exit */, 0, 0, 0, 0, 0, 0);
}

static long spawn_fork_spinner(void *stack_top) {
    unsigned long flags = 0x00010f00UL; /* CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD */
    unsigned long sp = ((unsigned long)stack_top & ~15UL);
    register long x0 __asm__("x0") = (long)flags;
    register long x1 __asm__("x1") = (long)sp;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register long x8 __asm__("x8") = 220;
    register void (*x9)(void) __asm__("x9") = fork_spinner;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "br x9\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8), "r"(x9)
        : "memory", "cc");
    return x0;
}

__attribute__((noreturn)) void _start_c(long *stack) {
    long argc = stack[0];
    char **argv = (char **)&stack[1];
    char **envp = &argv[argc + 1];

    /* 1. ExecMemfdCache coherence: overwrite in-place (O_TRUNC) and rename-replace both
     *    executed binaries and PROT_EXEC shared code mappings mid-session. */
    for (int iter = 0; iter < 5; iter++) {
        copy_file("/prog_v1", "/prog_live", 0755, 10);
        copy_file("/lib_v1.bin", "/lib_live.bin", 0755, 15);
        if (run_prog("/prog_live", envp, 20) != 11) fail(24);
        if (call_mapped_lib("/lib_live.bin", 25) != 11) fail(29);

        /* Overwrite in place (truncate + write). */
        copy_file("/prog_v2", "/prog_live", 0755, 30);
        copy_file("/lib_v2.bin", "/lib_live.bin", 0755, 35);
        if (run_prog("/prog_live", envp, 40) != 22) fail(44);
        if (call_mapped_lib("/lib_live.bin", 45) != 22) fail(49);

        /* Atomic rename replacement over the live paths. */
        copy_file("/prog_v1", "/prog_stage", 0755, 50);
        copy_file("/lib_v1.bin", "/lib_stage.bin", 0755, 55);
        if (sc6(276 /* SYS_renameat2 */, -100, (long)"/prog_stage", -100, (long)"/prog_live", 0, 0) != 0) {
            fail(58);
        }
        if (sc6(276 /* SYS_renameat2 */, -100, (long)"/lib_stage.bin", -100, (long)"/lib_live.bin", 0, 0) != 0) {
            fail(59);
        }
        if (run_prog("/prog_live", envp, 60) != 11) fail(64);
        if (call_mapped_lib("/lib_live.bin", 65) != 11) fail(69);
    }

    /* 2. OverlayStatCache + OvlWritableMapHold + RPC_RELEASE_HOLD fork barrier stress. */
    /* Flat 2D array avoids R_AARCH64_RELATIVE pointer relocations in freestanding no-interp PIE. */
    static const char ovl_dirs[5][16] = {
        "/ovl", "/ovl/lower", "/ovl/upper", "/ovl/work", "/ovl/merged"
    };
    for (int i = 0; i < 5; i++) {
        long r = sc6(34 /* SYS_mkdirat */, -100, (long)ovl_dirs[i], 0755, 0, 0, 0);
        if (r != 0 && r != -17 /* -EEXIST */) fail(70 + i);
    }

    long lfd = sc6(56, -100, (long)"/ovl/lower/shared.dat", 2 | 0x40 | 0x200, 0644, 0, 0);
    if (lfd < 0) fail(75);
    if (sc6(46 /* SYS_ftruncate */, lfd, 4096, 0, 0, 0, 0) != 0) fail(76);
    sc6(57, lfd, 0, 0, 0, 0, 0);

    if (sc6(40 /* SYS_mount */, (long)"overlay", (long)"/ovl/merged", (long)"overlay", 0,
            (long)"lowerdir=/ovl/lower,upperdir=/ovl/upper,workdir=/ovl/work", 0) != 0) {
        fail(77);
    }

    if (spawn_fork_spinner(g_fork_stack + sizeof(g_fork_stack)) <= 0) fail(78);

    for (uint32_t i = 1; i <= 25; i++) {
        long fd = sc6(56, -100, (long)"/ovl/merged/shared.dat", 2 /* O_RDWR */, 0, 0, 0);
        if (fd < 0) fail(80);
        long mapped = sc6(222 /* SYS_mmap */, 0, 4096, 3 /* PROT_READ|PROT_WRITE */,
                          1 /* MAP_SHARED */, fd, 0);
        if (mapped < 0) fail(81);
        volatile uint32_t *words = (volatile uint32_t *)(uintptr_t)mapped;
        words[0] = 0x5a000000u | i;
        words[1] = ~i;
        /* Stat while writable MAP_SHARED hold is active, then release hold via munmap racing fork(). */
        struct k_stat st;
        if (sc6(79 /* SYS_newfstatat */, -100, (long)"/ovl/merged/shared.dat", (long)&st, 0, 0, 0) != 0) {
            fail(82);
        }
        if (sc6(215 /* SYS_munmap */, mapped, 4096, 0, 0, 0, 0) != 0) fail(83);
        /* Resize via ftruncate and verify OverlayStatCache immediately reports the new st_size. */
        int64_t new_sz = 4096 + (int64_t)(i * 64);
        if (sc6(46 /* SYS_ftruncate */, fd, new_sz, 0, 0, 0, 0) != 0) fail(84);
        if (sc6(79, -100, (long)"/ovl/merged/shared.dat", (long)&st, 0, 0, 0) != 0) fail(85);
        if (st.st_size != new_sz) fail(86);
        uint32_t check[2] = { 0, 0 };
        if (sc6(67 /* SYS_pread64 */, fd, (long)check, 8, 0, 0, 0) != 8) fail(87);
        if (check[0] != (0x5a000000u | i) || check[1] != ~i) fail(88);
        sc6(57, fd, 0, 0, 0, 0, 0);
    }

    __atomic_store_n(&g_fork_stop, 1u, __ATOMIC_RELEASE);
    while (__atomic_load_n(&g_fork_done, __ATOMIC_ACQUIRE) == 0) {
        sc6(124 /* SYS_sched_yield */, 0, 0, 0, 0, 0, 0);
    }
    if (__atomic_load_n(&g_fork_count, __ATOMIC_ACQUIRE) == 0) fail(89);

    static const char ok[] = "cache_coherence_ok\n";
    sc6(64, 1, (long)ok, sizeof(ok) - 1, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  b _start_c\n"
);
"#;

    let driver_bin_path = compile_guest_c(
        &cc,
        "tier3_cache_coherence_driver",
        &["-mno-outline-atomics"],
        DRIVER_SRC,
        &mut temps,
    );
    let store_dir = init_empty_rootfs_store("tier3_cache_coherence", &mut temps);
    let _cleanup = TempPaths(temps);

    for (guest_path, host_path) in [
        ("/driver", &driver_bin_path),
        ("/prog_v1", &prog1_bin_path),
        ("/prog_v2", &prog2_bin_path),
    ] {
        appine_kernel::write_file(
            &store_dir,
            guest_path,
            &std::fs::read(host_path).unwrap(),
            0o755,
            true,
            0,
            0,
        )
        .unwrap();
    }
    let make_code_blob = |ret_val: u32| -> Vec<u8> {
        let mut blob = vec![0u8; 65536];
        // mov w0, #ret_val ; ret
        let mov = 0x5280_0000u32 | (ret_val << 5);
        blob[0..4].copy_from_slice(&mov.to_le_bytes());
        blob[4..8].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        blob
    };
    for (guest_path, ret_val) in [("/lib_v1.bin", 11u32), ("/lib_v2.bin", 22u32)] {
        appine_kernel::write_file(
            &store_dir,
            guest_path,
            &make_code_blob(ret_val),
            0o755,
            true,
            0,
            0,
        )
        .unwrap();
    }

    run_tier3_rootfs_expect_ok(
        &store_dir,
        &helper_path,
        "/driver",
        "cache_coherence_ok\n",
        "tier3 cache coherence",
    );
}

#[test]
fn tier3_security_boundary_adversarial_and_host_hygiene() {
    use appine_kernel::{ExitStatus, Machine, MachineOptions, Stdio, Tier};
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};

    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_security_boundary_adversarial_and_host_hygiene: no C compiler found"
        );
        return;
    };

    let mut temps = Vec::new();
    let (_, helper_path) = output("libappine_native_guest_sec_hygiene.so");
    temps.push(helper_path.clone());
    build_native_guest_helper(&cc, &helper_path);

    const ADV_SRC: &str = r#"
#include <stdint.h>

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

__attribute__((noreturn)) static void fail(int code) {
    sc6(94 /* SYS_exit_group */, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static int contains(const char *hay, long hay_len, const char *needle) {
    long nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || nlen > hay_len) return 0;
    for (long i = 0; i <= hay_len - nlen; i++) {
        long j = 0;
        while (j < nlen && hay[i + j] == needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

static uint64_t parse_hex(const char *s, const char **end_out) {
    uint64_t v = 0;
    while ((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f') || (*s >= 'A' && *s <= 'F')) {
        uint64_t d = (*s <= '9') ? (uint64_t)(*s - '0')
                   : (*s <= 'F') ? (uint64_t)(*s - 'A' + 10)
                                 : (uint64_t)(*s - 'a' + 10);
        v = (v << 4) | d;
        s++;
    }
    if (end_out) *end_out = s;
    return v;
}

static uint8_t g_child_stack[65536] __attribute__((aligned(16)));
static uint8_t g_forged_frame[4688] __attribute__((aligned(16)));
static volatile int g_fault_kind = 0;
static volatile uint64_t g_fault_ctid = 0;

__attribute__((noreturn)) static void fault_child_entry(void) {
    sc6(96 /* SYS_set_tid_address */, (long)g_fault_ctid, 0, 0, 0, 0, 0);
    int kind = g_fault_kind;
    if (kind == 1) {
        /* SIGSEGV (11) */
        *(volatile uint32_t *)0 = 1u;
    } else if (kind == 2) {
        /* SIGBUS (7): read beyond 0-length memfd mapping */
        long mfd = sc6(279 /* SYS_memfd_create */, (long)"bus", 0, 0, 0, 0, 0);
        if (mfd < 0) sc6(94, 90, 0, 0, 0, 0, 0);
        long p = sc6(222 /* SYS_mmap */, 0, 4096, 1 /* PROT_READ */, 1 /* MAP_SHARED */, mfd, 0);
        if (p < 0) sc6(94, 91, 0, 0, 0, 0, 0);
        volatile uint32_t sink = *(volatile uint32_t *)(uintptr_t)p;
        (void)sink;
    } else if (kind == 3) {
        /* SIGILL (4): UDF #0 */
        __asm__ volatile(".inst 0x00000000");
    } else if (kind == 4) {
        /* SIGFPE (8) */
        long pid = sc6(172, 0, 0, 0, 0, 0, 0);
        long tid = sc6(178, 0, 0, 0, 0, 0, 0);
        sc6(131 /* SYS_tgkill */, pid, tid, 8 /* SIGFPE */, 0, 0, 0);
    }
    sc6(94, 99, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static long spawn_vm_fault_child(void *stack_top) {
    register long x8 __asm__("x8") = 220; /* SYS_clone */
    register long x0 __asm__("x0") = 0x100 | 17; /* CLONE_VM | SIGCHLD */
    register long x1 __asm__("x1") = (long)stack_top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    register void (*x9)(void) __asm__("x9") = fault_child_entry;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "br x9\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x9)
        : "memory", "cc");
    return x0;
}

static void forge_sigreturn_child(uint64_t bad_pc, uint64_t bad_sp) {
    for (unsigned long i = 0; i < sizeof(g_forged_frame); i++) g_forged_frame[i] = 0;
    /* AArch64 struct rt_sigframe offsets: SP=560, PC=568, PSTATE=576, RESERVED=592 */
    *(uint64_t *)(g_forged_frame + 560) = bad_sp;
    *(uint64_t *)(g_forged_frame + 568) = bad_pc;
    *(uint64_t *)(g_forged_frame + 576) = 0; /* EL0t */
    *(uint32_t *)(g_forged_frame + 592) = 0x46508001u; /* FPSIMD_MAGIC */
    *(uint32_t *)(g_forged_frame + 596) = 528u;        /* FPSIMD_SIZE */
    register uint64_t frame __asm__("x9") = (uint64_t)(uintptr_t)g_forged_frame;
    __asm__ volatile(
        "mov sp, %0\n"
        "mov x8, #139\n" /* SYS_rt_sigreturn */
        "svc #0\n"
        :
        : "r"(frame)
        : "x8", "memory");
    sc6(94, 98, 0, 0, 0, 0, 0);
}

__attribute__((noreturn)) void _start(void) {
    /* 1. Adversarial unpatched JIT `svc #0` outside Fast-SVC `.text`: must still trap through
     *    seccomp-bpf into Appine kernel (guest PID + guest VFS), never executing host syscalls. */
    long jit = sc6(222 /* SYS_mmap */, 0, 65536, 7 /* RWX */, 0x22 /* PRIVATE|ANON */, -1, 0);
    if (jit < 0) fail(10);
    uint32_t *insns = (uint32_t *)(uintptr_t)jit;
    /* Stub 0: mov x8, #172 (SYS_getpid); svc #0; ret */
    insns[0] = 0xd2801588u;
    insns[1] = 0xd4000001u;
    insns[2] = 0xd65f03c0u;
    /* Stub 1 at +16: mov x8, #56 (SYS_openat); svc #0; ret */
    insns[4] = 0xd2800708u;
    insns[5] = 0xd4000001u;
    insns[6] = 0xd65f03c0u;
    __asm__ volatile(
        "dc cvau, %0\n"
        "dsb ish\n"
        "ic ivau, %0\n"
        "dsb ish\n"
        "isb\n"
        :
        : "r"(insns)
        : "memory");
    long (*jit_getpid)(void) = (long (*)(void))(uintptr_t)&insns[0];
    long (*jit_openat)(long, const char *, long, long) =
        (long (*)(long, const char *, long, long))(uintptr_t)&insns[4];

    long expected_pid = sc6(172, 0, 0, 0, 0, 0, 0);
    if (jit_getpid() != expected_pid) fail(11);
    if (jit_openat(-100, "/etc/hostname", 0, 0) != -2 /* -ENOENT in empty guest rootfs */) fail(12);
    long gfd = jit_openat(-100, "/guest_marker", 0, 0);
    if (gfd < 0) fail(13);
    sc6(57, gfd, 0, 0, 0, 0, 0);
    sc6(215, jit, 65536, 0, 0, 0, 0);

    /* 2. Adversarial forged rt_sigreturn frames pointing >= 256 GiB (both PC and SP). */
    for (int which = 0; which < 2; which++) {
        long child = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
        if (child < 0) fail(20 + which);
        if (child == 0) {
            uint64_t valid_pc = (uint64_t)(uintptr_t)&_start;
            uint64_t valid_sp = (uint64_t)(uintptr_t)(g_child_stack + sizeof(g_child_stack));
            if (which == 0) forge_sigreturn_child(0x4000000000ULL, valid_sp);
            else forge_sigreturn_child(valid_pc, 0x4000000000ULL);
        }
        int st = 0;
        if (sc6(260 /* SYS_wait4 */, child, (long)&st, 0, 0, 0, 0) != child) fail(24 + which);
        if ((st & 0x7f) != 11 /* SIGSEGV */) fail(26 + which);
    }

    /* 3. SIGSEGV, SIGBUS, SIGILL, SIGFPE in CLONE_VM children with invalid clear_child_tid
     *    (both unmapped < 256 GiB and >= 256 GiB) must never kill the parent or host. */
    const int expected_sigs[4] = { 11, 7, 4, 8 };
    const uint64_t bad_ctids[2] = { 0x00100000ULL, 0x4000001000ULL };
    for (int ci = 0; ci < 2; ci++) {
        for (int ki = 0; ki < 4; ki++) {
            g_fault_kind = ki + 1;
            g_fault_ctid = bad_ctids[ci];
            long child = spawn_vm_fault_child(g_child_stack + sizeof(g_child_stack));
            if (child <= 0) fail(30 + ci * 4 + ki);
            int st = 0;
            if (sc6(260, child, (long)&st, 0, 0, 0, 0) != child) fail(40 + ci * 4 + ki);
            if ((st & 0x7f) != expected_sigs[ki]) fail(50 + ci * 4 + ki);
        }
    }

    /* 4. /proc/self/maps must never expose >= 256 GiB, SIGRET_STUB_VA, or host helper paths. */
    long mfd = sc6(56, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
    if (mfd < 0) fail(60);
    static char maps[65536];
    long total = 0;
    while (total < (long)sizeof(maps) - 1) {
        long n = sc6(63, mfd, (long)(maps + total), (long)sizeof(maps) - 1 - total, 0, 0, 0);
        if (n < 0) fail(61);
        if (n == 0) break;
        total += n;
    }
    sc6(57, mfd, 0, 0, 0, 0, 0);
    if (total <= 0) fail(62);
    maps[total] = '\0';
    if (contains(maps, total, "libappine_native_guest") ||
        contains(maps, total, "linker64") ||
        contains(maps, total, "base.apk")) {
        fail(63);
    }
    const char *p = maps;
    while (p < maps + total) {
        const char *dash = 0;
        const char *space = 0;
        uint64_t lo = parse_hex(p, &dash);
        if (!dash || *dash != '-') fail(64);
        uint64_t hi = parse_hex(dash + 1, &space);
        if (lo == 0x3ff8000000ULL || hi > 0x4000000000ULL) fail(65);
        while (p < maps + total && *p != '\n') p++;
        if (p < maps + total) p++;
    }

    static const char ok[] = "security_boundary_ok\n";
    sc6(64, 1, (long)ok, sizeof(ok) - 1, 0, 0, 0);
    sc6(94, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    let adv_bin_path = compile_guest_c(&cc, "tier3_sec_adversarial", &[], ADV_SRC, &mut temps);

    const SLEEP_SRC: &str = r#"
struct ts { long s; long ns; };
__attribute__((noreturn)) void _start(void) {
    struct ts req = { 60, 0 };
    static const char ready[] = "ready\n";
    register long x8 __asm__("x8") = 64;
    register long x0 __asm__("x0") = 1;
    register long x1 __asm__("x1") = (long)ready;
    register long x2 __asm__("x2") = 6;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    x8 = 101; /* SYS_nanosleep */
    x0 = (long)&req;
    x1 = 0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    x8 = 94;
    x0 = 0;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    __builtin_unreachable();
}
"#;
    let sleep_bin_path = compile_guest_c(&cc, "tier3_hygiene_sleeper", &[], SLEEP_SRC, &mut temps);

    const CRASH_SRC: &str = r#"
__attribute__((noreturn)) void _start(void) {
    *(volatile unsigned int *)0 = 1u;
    __builtin_unreachable();
}
"#;
    let crash_bin_path = compile_guest_c(&cc, "tier3_hygiene_crasher", &[], CRASH_SRC, &mut temps);

    let store_dir = init_empty_rootfs_store("tier3_sec_hygiene", &mut temps);
    let _cleanup = TempPaths(temps);
    appine_kernel::write_file(
        &store_dir,
        "/adv",
        &std::fs::read(&adv_bin_path).unwrap(),
        0o755,
        true,
        0,
        0,
    )
    .unwrap();
    appine_kernel::write_file(&store_dir, "/guest_marker", b"ok\n", 0o644, true, 0, 0).unwrap();

    // Part A: adversarial security checks (both Fast-SVC on and off).
    run_tier3_rootfs_expect_ok(
        &store_dir,
        &helper_path,
        "/adv",
        "security_boundary_ok\n",
        "tier3 adversarial security",
    );

    // Part B: external SIGKILL of appine-run must leave zero orphan/zygote helper processes.
    let helper_name = helper_path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let count_matching_helpers = || -> Vec<String> {
        proc_pid_dirs()
            .into_iter()
            .filter_map(|(pid, path)| {
                let cmd = std::fs::read(path.join("cmdline")).unwrap_or_default();
                let cmd_str = String::from_utf8_lossy(&cmd).replace('\0', " ");
                cmd_str
                    .contains(&helper_name)
                    .then(|| format!("pid={pid} cmd={cmd_str}"))
            })
            .collect()
    };
    let mut sleeper = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args(["--tier", "3", "--native-guest"])
        .arg(&helper_path)
        .args(["--env", "APPINE_NATIVE_EXEC=1"])
        .arg(&sleep_bin_path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn sleeper appine-run");
    {
        use std::io::Read;
        let mut buf = [0u8; 6];
        sleeper
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut buf)
            .expect("wait for sleeper ready");
        assert_eq!(&buf, b"ready\n");
    }
    sleeper.kill().expect("SIGKILL appine-run");
    let _ = sleeper.wait();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let lingering = count_matching_helpers();
        if lingering.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "lingering helper/zygote processes after SIGKILL of appine-run: {lingering:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Part C: repeated Machine::start -> native guest crash/sleep -> Machine::shutdown cycles
    // must leak zero SHM/ctrl FDs and leave zero zombie helper children.
    let count_open_fds = || -> (usize, usize) {
        let mut total = 0usize;
        let mut shm = 0usize;
        if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
            for ent in entries.flatten() {
                total += 1;
                if let Ok(target) = std::fs::read_link(ent.path())
                    && target.to_string_lossy().contains("appine-native-shm")
                {
                    shm += 1;
                }
            }
        }
        (total, shm)
    };
    let count_zombie_children = || -> Vec<String> {
        let my_pid = std::process::id().to_string();
        proc_pid_dirs()
            .into_iter()
            .filter_map(|(pid, path)| {
                let status = std::fs::read_to_string(path.join("status")).ok()?;
                let is_my_child = status
                    .lines()
                    .any(|l| l.strip_prefix("PPid:").is_some_and(|v| v.trim() == my_pid));
                let is_zombie = status
                    .lines()
                    .any(|l| l.starts_with("State:") && l.contains("Z (zombie)"));
                (is_my_child && is_zombie).then_some(pid)
            })
            .collect()
    };

    let run_cycle = |crash: bool| {
        let machine = Machine::start(&MachineOptions {
            tier: Tier::Native,
            native_guest: Some(helper_path.clone()),
            rootfs: None,
            dbt_cache_dir: None,
            memory_limit: None,
            low_port_offset: None,
            always_map_low_ports: false,
            exception_trace: false,
        })
        .expect("Machine::start Tier::Native");
        let console = machine.open_console(24, 80).expect("open_console");
        let pid = if crash {
            machine
                .spawn(
                    crash_bin_path.as_os_str().as_bytes(),
                    &[b"crash".to_vec()],
                    &[b"APPINE_NATIVE_EXEC=1".to_vec()],
                    Stdio::Console(console),
                )
                .expect("spawn crasher")
        } else {
            // Run the sleeper and terminate the whole machine via shutdown/drop mid-sleep.
            machine
                .spawn(
                    sleep_bin_path.as_os_str().as_bytes(),
                    &[b"sleeper".to_vec()],
                    &[b"APPINE_NATIVE_EXEC=1".to_vec()],
                    Stdio::Console(console),
                )
                .expect("spawn sleeper")
        };
        if crash {
            assert!(
                matches!(
                    machine.wait(pid),
                    ExitStatus::Signaled { signal, .. } if signal.number() == 11
                ),
                "expected SIGSEGV exit status for crasher"
            );
        } else {
            std::thread::sleep(Duration::from_millis(40));
        }
        machine.shutdown(appine_kernel::Power::PowerOff, Duration::from_secs(2));
        drop(machine);
    };

    // Warm up once so process-lifetime --zygote is established before measuring deltas.
    run_cycle(true);
    let (fds_base, shm_base) = count_open_fds();
    for i in 0..6 {
        run_cycle(i % 2 == 0);
    }
    let (fds_after, shm_after) = count_open_fds();
    assert_eq!(
        shm_after, shm_base,
        "leaked appine-native-shm FDs across Machine start/crash/shutdown cycles: before={shm_base} after={shm_after}"
    );
    assert!(
        fds_after <= fds_base + 1,
        "leaked host FDs across Machine start/crash/shutdown cycles: before={fds_base} after={fds_after}"
    );
    let zombies = count_zombie_children();
    assert!(
        zombies.is_empty(),
        "zombie helper child processes remained after Machine::shutdown: {zombies:?}"
    );
}

#[test]
fn tier3_oom_memory_limit_accounts_for_helper_rss_and_kills_hog() {
    let Some(cc) = find_c_compiler() else {
        eprintln!("skipping tier3_oom_memory_limit: no C compiler found");
        return;
    };
    let (_, helper_path) = output("libappine_native_guest_oom.so");
    let (_, src_base) = output("tier3_oom_hog");
    let src_path = src_base.with_extension("c");
    let (_, bin_path) = output("tier3_oom_hog_bin");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        src_path.clone(),
        bin_path.clone(),
    ]);
    build_native_guest_helper(&cc, &helper_path);

    // Freestanding static AArch64 guest that maps and dirties `mb` MiB of private anonymous memory
    // in 4 MiB chunks with a brief 10 ms nanosleep between chunks so Appine's 20 ms OOM poller
    // observes helper RSS growth cleanly.
    std::fs::write(
        &src_path,
        r#"
typedef unsigned long u64;
typedef long i64;
struct timespec { i64 sec; i64 nsec; };

static i64 sc6(u64 nr, u64 a0, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5) {
    register u64 x8 __asm__("x8") = nr;
    register u64 x0 __asm__("x0") = a0;
    register u64 x1 __asm__("x1") = a1;
    register u64 x2 __asm__("x2") = a2;
    register u64 x3 __asm__("x3") = a3;
    register u64 x4 __asm__("x4") = a4;
    register u64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
        : "memory");
    return (i64)x0;
}

static u64 parse_u64(const char *s) {
    u64 v = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (u64)(*s - '0');
        s++;
    }
    return v;
}

void c_main(u64 *sp) {
    u64 argc = sp[0];
    u64 target_mb = 16;
    if (argc >= 2) {
        target_mb = parse_u64((const char *)sp[2]);
    }
    const u64 chunk = 4ULL << 20;
    u64 n_chunks = (target_mb + 3) / 4;
    struct timespec ts = { 0, 10000000 }; // 10 ms
    for (u64 i = 0; i < n_chunks; i++) {
        i64 addr = sc6(222, 0, chunk, 3, 0x22, (u64)-1, 0); // mmap RW PRIVATE|ANON
        if (addr < 0) sc6(94, 2, 0, 0, 0, 0, 0);
        volatile unsigned char *p = (volatile unsigned char *)(u64)addr;
        for (u64 off = 0; off < chunk; off += 4096) {
            p[off] = (unsigned char)(i ^ (off >> 12));
        }
        sc6(101, (u64)&ts, 0, 0, 0, 0, 0); // nanosleep
    }
    // Hold pages briefly after reaching target so the OOM poller runs at least twice.
    for (int i = 0; i < 6; i++) {
        sc6(101, (u64)&ts, 0, 0, 0, 0, 0);
    }
    sc6(94, 0, 0, 0, 0, 0, 0); // exit_group(0)
    for (;;) {}
}

__asm__(
    ".globl _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl c_main\n"
    "  b .\n"
);
"#,
    )
    .unwrap();

    let status = Command::new(&cc)
        .args([
            "-O2",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("compile oom_hog");
    assert!(status.success(), "compiling oom_hog failed");

    let run_hog = |mb: &str| {
        Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args([
                "--tier",
                "3",
                "--native-guest",
                helper_path.to_str().unwrap(),
                "--memory-limit",
                "96M",
                "--",
                bin_path.to_str().unwrap(),
                mb,
            ])
            .env("APPINE_NATIVE_EXEC", "1")
            .output()
            .expect("run oom_hog")
    };

    // 1. Staying well under --memory-limit 96M succeeds without false OOM kills.
    let ok_out = run_hog("20");
    assert!(
        ok_out.status.success(),
        "20 MiB Tier 3 helper should survive --memory-limit 96M; status={:?}, stderr={}",
        ok_out.status,
        stderr(&ok_out)
    );

    // 2. Exceeding --memory-limit 96M inside the Tier 3 helper must trigger Appine's OOM killer
    //    and report the helper's real RSS instead of letting helpers bypass the limit.
    let kill_out = run_hog("200");
    let err = stderr(&kill_out);
    assert_eq!(
        kill_out.status.code(),
        Some(137),
        "200 MiB Tier 3 helper must be SIGKILLed (137) under --memory-limit 96M; status={:?}, stderr={err}",
        kill_out.status
    );
    assert!(
        err.contains("appine: out of memory: killed process"),
        "expected Appine OOM kill message in stderr, got: {err}"
    );
    // Verify the OOM line reports a real helper RSS (>= 32 MiB), not 0 kB.
    let rss_kb = err
        .split("rss:")
        .nth(1)
        .and_then(|s| s.split("kB").next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    assert!(
        rss_kb >= 32 * 1024,
        "expected helper RSS >= 32768 kB in OOM kill report, got {rss_kb} kB; stderr={err}"
    );
}

#[test]
fn tier3_munmap_redzone_and_read_implies_exec_fork_mdwe() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_munmap_redzone_and_read_implies_exec_fork_mdwe: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_bugs.so");
    let (_, guest_src_base) = output("tier3_bugs_probe");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_bugs_probe_bin");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
typedef unsigned long u64;
typedef unsigned int u32;

#define SYS_write       64
#define SYS_personality 92
#define SYS_exit_group  94
#define SYS_prctl       167
#define SYS_brk         214
#define SYS_munmap      215
#define SYS_clone       220
#define SYS_mmap        222
#define SYS_wait4       260

#define PROT_READ   1
#define PROT_WRITE  2
#define MAP_PRIVATE 0x02
#define MAP_ANON    0x20
#define SIGCHLD     17
#define SIGSEGV     11
#define READ_IMPLIES_EXEC 0x00400000UL
#define PR_SET_MDWE 65
#define PR_MDWE_REFUSE_EXEC_GAIN 1

/* Generic syscall wrapper where x8 comes from a parameter register (not `mov x8, #imm`),
 * ensuring Fast-SVC patches its `svc #0` even when called with SYS_munmap. */
__attribute__((noinline))
static long generic_sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static void write_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    generic_sc6(SYS_write, 1, (long)s, (long)n, 0, 0, 0);
}

static void flush_insn(void *addr) {
    __asm__ volatile(
        "dc cvau, %0\n"
        "dsb ish\n"
        "ic ivau, %0\n"
        "dsb ish\n"
        "isb\n"
        :: "r"(addr) : "memory");
}

static long do_fork(void) {
    register long x8 __asm__("x8") = SYS_clone;
    register long x0 __asm__("x0") = SIGCHLD;
    register long x1 __asm__("x1") = 0;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = 0;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                     : "memory", "cc");
    return x0;
}

/* Executes Fast-SVC munmap(unmap_addr, unmap_len) while SP sits at temp_sp (80 bytes above the
 * unmapped page boundary so [sp - 64, sp] stays mapped while [sp - 160, sp - 136) is unmapped). */
__attribute__((noinline))
static long munmap_on_shifted_sp(u64 unmap_addr, u64 unmap_len, u64 temp_sp) {
    register long x0 __asm__("x0") = (long)unmap_addr;
    register long x1 __asm__("x1") = (long)unmap_len;
    register u64 x2 __asm__("x2") = temp_sp;
    register long x8 __asm__("x8") = SYS_munmap;
    __asm__ volatile(
        "mov x19, sp\n"
        "mov sp, x2\n"
        "svc #0\n"
        "mov sp, x19\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x8)
        : "x19", "memory", "cc");
    return x0;
}

static u64 detect_page_size(void) {
    /* Probe host page size via two adjacent-size mmaps; 4 KiB or 16 KiB or 64 KiB. */
    long a = generic_sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (a < 0) return 4096;
    /* Try unmapping a 4 KiB subpage; if host page is 16 KiB, 4 KiB unmap rounds up or still works.
     * For the red-zone test, 64 KiB covers every possible Linux ARM64 host page size cleanly. */
    generic_sc6(SYS_munmap, a, 65536, 0, 0, 0, 0);
    return 65536;
}

void _start(void) {
    u64 pg = detect_page_size();

    /* 1. Bug A: Fast-SVC SYS_munmap unmapping [sp - 160, sp - 64) must not fault on return. */
    long r1 = generic_sc6(SYS_mmap, 0, (long)(2 * pg), PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANON, -1, 0);
    if (r1 < 0) {
        write_str("FAIL_MMAP_1\n");
        generic_sc6(SYS_exit_group, 10, 0, 0, 0, 0, 0);
    }
    u64 base = (u64)r1;
    long ur = munmap_on_shifted_sp(base, pg, base + pg + 80);
    if (ur != 0) {
        write_str("FAIL_MUNMAP_REDZONE\n");
        generic_sc6(SYS_exit_group, 11, 0, 0, 0, 0, 0);
    }
    generic_sc6(SYS_munmap, (long)(base + pg), (long)pg, 0, 0, 0, 0);
    write_str("OK_MUNMAP_REDZONE\n");

    /* 2. Bug B: HDR_FLAG_READ_IMPLIES_EXEC must be inherited across native fork(). */
    if (generic_sc6(SYS_personality, (long)READ_IMPLIES_EXEC, 0, 0, 0, 0, 0) < 0) {
        write_str("FAIL_PERSONALITY\n");
        generic_sc6(SYS_exit_group, 20, 0, 0, 0, 0, 0);
    }
    long pid = do_fork();
    if (pid < 0) {
        write_str("FAIL_FORK_1\n");
        generic_sc6(SYS_exit_group, 21, 0, 0, 0, 0, 0);
    }
    if (pid == 0) {
        long p = generic_sc6(SYS_mmap, 0, (long)pg, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANON, -1, 0);
        if (p < 0) generic_sc6(SYS_exit_group, 22, 0, 0, 0, 0, 0);
        *(volatile u32 *)p = 0xd65f03c0u; /* ret */
        flush_insn((void *)p);
        ((void (*)(void))p)();
        generic_sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }
    int st1 = 0;
    generic_sc6(SYS_wait4, pid, (long)&st1, 0, 0, 0, 0);
    if (st1 != 0) {
        write_str("FAIL_FORK_RIE\n");
        generic_sc6(SYS_exit_group, 23, 0, 0, 0, 0, 0);
    }
    write_str("OK_FORK_RIE\n");

    /* 3. Bug C: handle_brk under READ_IMPLIES_EXEC + PR_SET_MDWE must NOT map heap RWX. */
    long pid2 = do_fork();
    if (pid2 < 0) {
        write_str("FAIL_FORK_2\n");
        generic_sc6(SYS_exit_group, 30, 0, 0, 0, 0, 0);
    }
    if (pid2 == 0) {
        if (generic_sc6(SYS_prctl, PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0, 0) != 0) {
            generic_sc6(SYS_exit_group, 31, 0, 0, 0, 0, 0);
        }
        long cur = generic_sc6(SYS_brk, 0, 0, 0, 0, 0, 0);
        long grown = generic_sc6(SYS_brk, cur + (long)(2 * pg), 0, 0, 0, 0, 0);
        if (grown < cur + (long)(2 * pg)) {
            generic_sc6(SYS_exit_group, 32, 0, 0, 0, 0, 0);
        }
        u64 code_addr = ((u64)cur + pg - 1) & ~(pg - 1);
        *(volatile u32 *)code_addr = 0xd65f03c0u; /* ret */
        flush_insn((void *)code_addr);
        /* Must SIGSEGV because MDWE prevents RWX heap growth even with READ_IMPLIES_EXEC. */
        ((void (*)(void))code_addr)();
        generic_sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }
    int st2 = 0;
    generic_sc6(SYS_wait4, pid2, (long)&st2, 0, 0, 0, 0);
    int sig2 = st2 & 0x7f;
    if (sig2 != SIGSEGV) {
        write_str("FAIL_BRK_MDWE_RWX\n");
        generic_sc6(SYS_exit_group, 33, 0, 0, 0, 0, 0);
    }
    write_str("OK_BRK_MDWE\n");

    generic_sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).expect("write guest source");
    compile_freestanding_pie(
        &cc,
        &["-fno-stack-protector"],
        &[&guest_src_path],
        &guest_bin_path,
        "tier3 bugs probe guest",
    );

    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args([
            "--tier",
            "3",
            "--native-guest",
            helper_path.to_str().unwrap(),
            "--",
            guest_bin_path.to_str().unwrap(),
        ])
        .env("APPINE_NATIVE_EXEC", "1")
        .env("APPINE_NATIVE_FAST_SVC", "1")
        .output()
        .expect("run tier3 bugs probe");

    let out_s = stdout(&out);
    let err_s = stderr(&out);
    assert!(
        out.status.success(),
        "tier3 bugs probe failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
        out.status
    );
    assert!(out_s.contains("OK_MUNMAP_REDZONE"), "stdout:\n{out_s}");
    assert!(out_s.contains("OK_FORK_RIE"), "stdout:\n{out_s}");
    assert!(out_s.contains("OK_BRK_MDWE"), "stdout:\n{out_s}");
}

#[test]
fn tier3_lazy_neon_preserved_across_fast_svc_signals_and_fork() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_lazy_neon_preserved_across_fast_svc_signals_and_fork: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_neon.so");
    let (_, guest_src_base) = output("tier3_neon_probe");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_neon_probe_bin");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

#define SYS_close         57
#define SYS_pipe2         59
#define SYS_read          63
#define SYS_write         64
#define SYS_fstat         80
#define SYS_exit_group    94
#define SYS_clock_gettime 113
#define SYS_clock_getres  114
#define SYS_sched_yield   124
#define SYS_kill          129
#define SYS_rt_sigaction  134
#define SYS_rt_sigprocmask 135
#define SYS_gettimeofday  169
#define SYS_getpid        172
#define SYS_munmap        215
#define SYS_clone         220
#define SYS_mmap          222
#define SYS_wait4         260

#define PROT_READ   1
#define PROT_WRITE  2
#define MAP_PRIVATE 0x02
#define MAP_ANON    0x20
#define SIGUSR1     10
#define SIGUSR2     12
#define SIGPIPE     13
#define SIGCHLD     17
#define SIG_BLOCK   0
#define SIG_SETMASK 2
#define SA_SIGINFO  0x00000004UL
#define FPSIMD_MAGIC 0x46508001u

struct k_sigaction {
    void (*handler)(int, void *, void *);
    u64 flags;
    void (*restorer)(void);
    u64 mask;
};

struct FpSnapshot {
    u64 v[64];
    u32 fpcr;
    u32 fpsr;
    u64 tpidr;
};

__attribute__((noinline))
static long generic_sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

#define LOAD_NEON_Q(base) \
    "ldp q0,  q1,  [" base ", #0]\n"   \
    "ldp q2,  q3,  [" base ", #32]\n"  \
    "ldp q4,  q5,  [" base ", #64]\n"  \
    "ldp q6,  q7,  [" base ", #96]\n"  \
    "ldp q8,  q9,  [" base ", #128]\n" \
    "ldp q10, q11, [" base ", #160]\n" \
    "ldp q12, q13, [" base ", #192]\n" \
    "ldp q14, q15, [" base ", #224]\n" \
    "ldp q16, q17, [" base ", #256]\n" \
    "ldp q18, q19, [" base ", #288]\n" \
    "ldp q20, q21, [" base ", #320]\n" \
    "ldp q22, q23, [" base ", #352]\n" \
    "ldp q24, q25, [" base ", #384]\n" \
    "ldp q26, q27, [" base ", #416]\n" \
    "ldp q28, q29, [" base ", #448]\n" \
    "ldp q30, q31, [" base ", #480]\n"

#define SAVE_NEON_Q(base) \
    "stp q0,  q1,  [" base ", #0]\n"   \
    "stp q2,  q3,  [" base ", #32]\n"  \
    "stp q4,  q5,  [" base ", #64]\n"  \
    "stp q6,  q7,  [" base ", #96]\n"  \
    "stp q8,  q9,  [" base ", #128]\n" \
    "stp q10, q11, [" base ", #160]\n" \
    "stp q12, q13, [" base ", #192]\n" \
    "stp q14, q15, [" base ", #224]\n" \
    "stp q16, q17, [" base ", #256]\n" \
    "stp q18, q19, [" base ", #288]\n" \
    "stp q20, q21, [" base ", #320]\n" \
    "stp q22, q23, [" base ", #352]\n" \
    "stp q24, q25, [" base ", #384]\n" \
    "stp q26, q27, [" base ", #416]\n" \
    "stp q28, q29, [" base ", #448]\n" \
    "stp q30, q31, [" base ", #480]\n"

#define LOAD_FP_STATE(base) \
    LOAD_NEON_Q(base) \
    "ldr w11, [" base ", #512]\n" \
    "msr fpcr, x11\n" \
    "ldr w11, [" base ", #516]\n" \
    "msr fpsr, x11\n" \
    "ldr x11, [" base ", #520]\n" \
    "msr tpidr_el0, x11\n"

#define SAVE_FP_STATE(base) \
    SAVE_NEON_Q(base) \
    "mrs x11, fpcr\n" \
    "str w11, [" base ", #512]\n" \
    "mrs x11, fpsr\n" \
    "str w11, [" base ", #516]\n" \
    "mrs x11, tpidr_el0\n" \
    "str x11, [" base ", #520]\n"

#define CLOBBER_NEON \
    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", \
    "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15", \
    "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", \
    "v24", "v25", "v26", "v27", "v28", "v29", "v30", "v31"

/* Executes `svc #0` with zero compiler-generated instructions between loading `want` into
 * hardware q0..q31/fpcr/fpsr/tpidr_el0 and saving the post-syscall hardware state into `got`. */
__attribute__((noinline))
static long sc_with_fp_check(const struct FpSnapshot *want, struct FpSnapshot *got,
                             long nr, long a0, long a1, long a2, long a3) {
    register long r_nr __asm__("x8") = nr;
    register long r0 __asm__("x0") = a0;
    register long r1 __asm__("x1") = a1;
    register long r2 __asm__("x2") = a2;
    register long r3 __asm__("x3") = a3;
    register const struct FpSnapshot *r_want __asm__("x9") = want;
    register struct FpSnapshot *r_got __asm__("x10") = got;
    __asm__ volatile(
        LOAD_FP_STATE("%[w]")
        "svc #0\n"
        SAVE_FP_STATE("%[g]")
        : "+r"(r0)
        : "r"(r_nr), "r"(r1), "r"(r2), "r"(r3), [w] "r"(r_want), [g] "r"(r_got)
        : "x11", CLOBBER_NEON, "memory", "cc");
    return r0;
}

__attribute__((noinline))
static long munmap_shifted_with_fp_check(const struct FpSnapshot *want, struct FpSnapshot *got,
                                         u64 unmap_addr, u64 unmap_len, u64 temp_sp) {
    register long r0 __asm__("x0") = (long)unmap_addr;
    register long r1 __asm__("x1") = (long)unmap_len;
    register u64 r2 __asm__("x2") = temp_sp;
    register long r8 __asm__("x8") = SYS_munmap;
    register const struct FpSnapshot *r_want __asm__("x9") = want;
    register struct FpSnapshot *r_got __asm__("x10") = got;
    __asm__ volatile(
        LOAD_FP_STATE("%[w]")
        "mov x19, sp\n"
        "mov sp, x2\n"
        "svc #0\n"
        "mov sp, x19\n"
        SAVE_FP_STATE("%[g]")
        : "+r"(r0)
        : "r"(r1), "r"(r2), "r"(r8), [w] "r"(r_want), [g] "r"(r_got)
        : "x11", "x19", CLOBBER_NEON, "memory", "cc");
    return r0;
}

static void write_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    generic_sc6(SYS_write, 1, (long)s, (long)n, 0, 0, 0);
}

static void die(const char *msg, int code) {
    write_str(msg);
    generic_sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
}

static void fill_canary(struct FpSnapshot *s, u64 seed) {
    for (int i = 0; i < 64; i++) {
        s->v[i] = seed ^ (0x0102030405060708ULL * (u64)(i + 1)) ^ ((u64)i << 56);
    }
    s->fpcr = (1u << 22); /* RMode = RP (+inf), always preserved by hardware */
    s->fpsr = (1u << 4);  /* IXC sticky flag */
    s->tpidr = 0x123456789abcdef0ULL ^ seed;
}

static int fp_eq(const struct FpSnapshot *a, const struct FpSnapshot *b) {
    for (int i = 0; i < 64; i++) {
        if (a->v[i] != b->v[i]) return 0;
    }
    return a->fpcr == b->fpcr && a->fpsr == b->fpsr && a->tpidr == b->tpidr;
}

static struct FpSnapshot g_sig_expected;
static volatile int g_sig_count = 0;
static volatile int g_sig_all_ok = 1;

static void check_and_clobber_handler(int sig, void *si, void *uc_ptr) {
    (void)sig;
    (void)si;
    g_sig_count++;
    u64 tp = 0;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    if (tp != g_sig_expected.tpidr) {
        g_sig_all_ok = 0;
    }
    /* Inspect ucontext->uc_mcontext.__reserved (offset 176 + 288 = 464 from ucontext). */
    const u8 *res = (const u8 *)uc_ptr + 176 + 288;
    u32 magic = *(const u32 *)(res + 0);
    u32 fpsr = *(const u32 *)(res + 8);
    u32 fpcr = *(const u32 *)(res + 12);
    const u64 *vregs = (const u64 *)(res + 16);
    if (magic != FPSIMD_MAGIC || fpsr != g_sig_expected.fpsr || fpcr != g_sig_expected.fpcr) {
        g_sig_all_ok = 0;
    }
    for (int i = 0; i < 64; i++) {
        if (vregs[i] != g_sig_expected.v[i]) g_sig_all_ok = 0;
    }

    /* Clobber all NEON registers, FPCR, and FPSR inside handler to prove rt_sigreturn
     * restores them from the patched guest rt_sigframe. */
    struct FpSnapshot clobber;
    fill_canary(&clobber, 0xdeadbeefcafebabeULL ^ (u64)sig);
    clobber.fpcr = 0;
    clobber.fpsr = 0;
    __asm__ volatile(
        LOAD_NEON_Q("%0")
        "msr fpcr, xzr\n"
        "msr fpsr, xzr\n"
        :: "r"(clobber.v) : "memory");
}

void _start(void) {
    struct FpSnapshot want, got;
    u64 ts[2] = {0, 0};
    u8 statbuf[128];

    /* 1. Helper-local Fast-SVC syscalls (clock_gettime, clock_getres, gettimeofday, sched_yield). */
    fill_canary(&want, 0x1111222233334444ULL);
    if (sc_with_fp_check(&want, &got, SYS_clock_gettime, 1, (long)ts, 0, 0) != 0 ||
        !fp_eq(&want, &got)) {
        die("FAIL_LOCAL_CLOCK\n", 1);
    }
    if (sc_with_fp_check(&want, &got, SYS_clock_getres, 1, (long)ts, 0, 0) != 0 ||
        !fp_eq(&want, &got)) {
        die("FAIL_LOCAL_CLOCK_RES\n", 1);
    }
    if (sc_with_fp_check(&want, &got, SYS_gettimeofday, (long)ts, 0, 0, 0) != 0 ||
        !fp_eq(&want, &got)) {
        die("FAIL_LOCAL_GTOD\n", 1);
    }
    if (sc_with_fp_check(&want, &got, SYS_sched_yield, 0, 0, 0, 0) != 0 ||
        !fp_eq(&want, &got)) {
        die("FAIL_LOCAL_YIELD\n", 2);
    }
    write_str("OK_LOCAL\n");

    /* 2. BKL-free Fast-SVC pipe RPC (write + read) + fstat. */
    int fds[2] = {-1, -1};
    if (generic_sc6(SYS_pipe2, (long)fds, 0, 0, 0, 0, 0) != 0) die("FAIL_PIPE2\n", 3);
    char msg[16] = "hello-neon-pipe";
    char rbuf[16];
    fill_canary(&want, 0x5555666677778888ULL);
    if (sc_with_fp_check(&want, &got, SYS_write, fds[1], (long)msg, 15, 0) != 15 ||
        !fp_eq(&want, &got)) {
        die("FAIL_FAST_PIPE_W\n", 4);
    }
    if (sc_with_fp_check(&want, &got, SYS_read, fds[0], (long)rbuf, 15, 0) != 15 ||
        !fp_eq(&want, &got)) {
        die("FAIL_FAST_PIPE_R\n", 5);
    }
    if (sc_with_fp_check(&want, &got, SYS_fstat, fds[0], (long)statbuf, 0, 0) != 0 ||
        !fp_eq(&want, &got)) {
        die("FAIL_FAST_FSTAT\n", 6);
    }
    write_str("OK_FAST_RPC\n");

    /* 3. Signal delivery during lazy-FP Fast-SVC RPC (SIGPIPE on broken pipe write). */
    generic_sc6(SYS_close, fds[0], 0, 0, 0, 0, 0);
    struct k_sigaction sa;
    sa.handler = check_and_clobber_handler;
    sa.flags = SA_SIGINFO;
    sa.restorer = 0;
    sa.mask = 0;
    if (generic_sc6(SYS_rt_sigaction, SIGPIPE, (long)&sa, 0, 8, 0, 0) != 0 ||
        generic_sc6(SYS_rt_sigaction, SIGUSR1, (long)&sa, 0, 8, 0, 0) != 0 ||
        generic_sc6(SYS_rt_sigaction, SIGUSR2, (long)&sa, 0, 8, 0, 0) != 0) {
        die("FAIL_SIGACTION\n", 7);
    }
    fill_canary(&g_sig_expected, 0x9999aaaabbbbccccULL);
    g_sig_count = 0;
    g_sig_all_ok = 1;
    long epipe = sc_with_fp_check(&g_sig_expected, &got, SYS_write, fds[1], (long)msg, 4, 0);
    generic_sc6(SYS_close, fds[1], 0, 0, 0, 0, 0);
    if (epipe != -32 || g_sig_count != 1 || !g_sig_all_ok || !fp_eq(&g_sig_expected, &got)) {
        die("FAIL_SIGPIPE_LAZY_FP\n", 8);
    }
    write_str("OK_SIGPIPE_LAZY_FP\n");

    /* 4. Simultaneous delivery of 2 signals in one lazy-FP rt_sigprocmask(SIG_SETMASK). */
    u64 blk = (1ULL << (SIGUSR1 - 1)) | (1ULL << (SIGUSR2 - 1));
    u64 zero = 0;
    generic_sc6(SYS_rt_sigprocmask, SIG_BLOCK, (long)&blk, 0, 8, 0, 0);
    long self_pid = generic_sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    generic_sc6(SYS_kill, self_pid, SIGUSR1, 0, 0, 0, 0);
    generic_sc6(SYS_kill, self_pid, SIGUSR2, 0, 0, 0, 0);
    fill_canary(&g_sig_expected, 0x24681357fedcba98ULL);
    g_sig_count = 0;
    g_sig_all_ok = 1;
    long smr = sc_with_fp_check(&g_sig_expected, &got, SYS_rt_sigprocmask, SIG_SETMASK,
                                (long)&zero, 0, 8);
    if (smr != 0 || g_sig_count != 2 || !g_sig_all_ok || !fp_eq(&g_sig_expected, &got)) {
        die("FAIL_MULTI_SIG_LAZY_FP\n", 9);
    }
    write_str("OK_MULTI_SIG_LAZY_FP\n");

    /* 5. Fast-SVC SYS_munmap stack red-zone jump_guest_regs path. */
    u64 pg = 65536;
    long m = generic_sc6(SYS_mmap, 0, (long)(2 * pg), PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANON, -1, 0);
    if (m < 0) die("FAIL_MMAP\n", 10);
    fill_canary(&want, 0x13572468ace0bdf1ULL);
    long ur = munmap_shifted_with_fp_check(&want, &got, (u64)m, pg, (u64)m + pg + 80);
    generic_sc6(SYS_munmap, m + (long)pg, (long)pg, 0, 0, 0, 0);
    if (ur != 0 || !fp_eq(&want, &got)) die("FAIL_MUNMAP_JUMP_FP\n", 11);
    write_str("OK_MUNMAP_JUMP_FP\n");

    /* 6. Indirect Fast-SVC fork() preserves all NEON/FPCR/FPSR/TPIDR in both parent and child. */
    fill_canary(&want, 0x7777333399991111ULL);
    long pid = sc_with_fp_check(&want, &got, SYS_clone, SIGCHLD, 0, 0, 0);
    if (pid < 0) die("FAIL_FORK\n", 12);
    if (pid == 0) {
        generic_sc6(SYS_exit_group, fp_eq(&want, &got) ? 0 : 13, 0, 0, 0, 0, 0);
    }
    if (!fp_eq(&want, &got)) die("FAIL_FORK_PARENT_FP\n", 14);
    int st = 0;
    generic_sc6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0);
    if (st != 0) die("FAIL_FORK_CHILD_FP\n", 15);
    write_str("OK_FORK_FP\n");

    generic_sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).expect("write neon probe source");
    compile_freestanding_pie(
        &cc,
        &["-fno-stack-protector"],
        &[&guest_src_path],
        &guest_bin_path,
        "tier3 lazy neon probe guest",
    );

    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args([
            "--tier",
            "3",
            "--native-guest",
            helper_path.to_str().unwrap(),
            "--",
            guest_bin_path.to_str().unwrap(),
        ])
        .env("APPINE_NATIVE_EXEC", "1")
        .env("APPINE_NATIVE_FAST_SVC", "1")
        .output()
        .expect("run tier3 lazy neon probe");

    let out_s = stdout(&out);
    let err_s = stderr(&out);
    assert!(
        out.status.success(),
        "tier3 lazy neon probe failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
        out.status
    );
    for marker in [
        "OK_LOCAL",
        "OK_FAST_RPC",
        "OK_SIGPIPE_LAZY_FP",
        "OK_MULTI_SIG_LAZY_FP",
        "OK_MUNMAP_JUMP_FP",
        "OK_FORK_FP",
    ] {
        assert!(
            out_s.contains(marker),
            "missing {marker} in stdout:\n{out_s}"
        );
    }
}

#[test]
fn tier3_phase2_zygote_premap_direct_fallback_large_stack_and_shm_pool() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_phase2_zygote_premap_direct_fallback_large_stack_and_shm_pool: no C compiler found"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_phase2.so");
    let (_, guest_src_base) = output("tier3_phase2_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_phase2_bin");
    let (_, store_dir) = output("tier3_phase2_store");
    let (_, empty_dir) = output("tier3_phase2_empty");
    let (_, tar_base) = output("tier3_phase2_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        store_dir.clone(),
        empty_dir.clone(),
        tar_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>

typedef uint64_t u64;
typedef uint32_t u32;

#define SYS_openat        56
#define SYS_close         57
#define SYS_read          63
#define SYS_write         64
#define SYS_exit_group    94
#define SYS_clock_gettime 113
#define SYS_kill          129
#define SYS_rt_sigaction  134
#define SYS_getpid        172
#define SYS_clone         220
#define SYS_execve        221
#define SYS_wait4         260

#define AT_FDCWD          (-100)
#define O_RDONLY          0
#define SIGUSR1           10
#define SIGSEGV           11
#define SIGCHLD           17
#define SA_SIGINFO        0x00000004UL

#define AT_NULL           0
#define AT_PAGESZ         6
#define AT_HWCAP          16
#define AT_RANDOM         25
#define AT_SYSINFO_EHDR   33

struct k_sigaction {
    void (*handler)(int, void *, void *);
    unsigned long flags;
    void (*restorer)(void);
    unsigned long mask;
};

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
                     : "memory", "cc");
    return x0;
}

static void write_str(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    sc6(SYS_write, 1, (long)s, (long)n, 0, 0, 0);
}

__attribute__((noreturn)) static void die(const char *msg, int code) {
    write_str(msg);
    sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static int streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static int starts_with(const char *s, const char *pfx) {
    while (*pfx) {
        if (*s != *pfx) return 0;
        s++;
        pfx++;
    }
    return 1;
}

static int buf_contains(const char *buf, u64 len, const char *needle) {
    u64 nlen = 0;
    while (needle[nlen]) nlen++;
    if (nlen == 0 || nlen > len) return 0;
    for (u64 i = 0; i + nlen <= len; i++) {
        u64 j = 0;
        while (j < nlen && buf[i + j] == needle[j]) j++;
        if (j == nlen) return 1;
    }
    return 0;
}

static volatile int g_usr1_seen = 0;
static volatile int g_segv_seen = 0;

static void usr1_handler(int sig, void *si, void *uc) {
    (void)si;
    (void)uc;
    if (sig == SIGUSR1) g_usr1_seen++;
}

static void segv_handler(int sig, void *si, void *uc_ptr) {
    (void)si;
    if (sig == SIGSEGV) {
        g_segv_seen++;
        /* Advance ucontext->uc_mcontext.pc (offset 176 + 8 + 31*8 + 8 = 440) past 4-byte ldr. */
        u64 *pc_ptr = (u64 *)((uint8_t *)uc_ptr + 440);
        *pc_ptr += 4;
    }
}

static void verify_worker(char **envp, u64 *auxv) {
    /* 1. Verify auxv (AT_SYSINFO_EHDR with ELF header, AT_PAGESZ, AT_RANDOM). */
    int allow_dbt = 0;
    for (int i = 0; envp[i]; i++) {
        if (streq(envp[i], "ALLOW_DBT=1")) allow_dbt = 1;
    }
    u64 vdso = 0, pagesz = 0, rnd = 0;
    for (u64 *p = auxv; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_SYSINFO_EHDR) vdso = p[1];
        else if (p[0] == AT_PAGESZ) pagesz = p[1];
        else if (p[0] == AT_RANDOM) rnd = p[1];
    }
    if (vdso == 0 || (!allow_dbt && vdso >= 0x4000000000ULL)) die("FAIL_VDSO_VA\n", 10);
    const uint8_t *ehdr = (const uint8_t *)(uintptr_t)vdso;
    if (ehdr[0] != 0x7f || ehdr[1] != 'E' || ehdr[2] != 'L' || ehdr[3] != 'F') {
        die("FAIL_VDSO_ELF\n", 11);
    }
    if (pagesz < 4096 || (pagesz & (pagesz - 1)) != 0 || rnd == 0) die("FAIL_AUXV\n", 12);

    /* 2. Verify clock_gettime works. */
    u64 ts[2] = {0, 0};
    if (sc6(SYS_clock_gettime, 1, (long)ts, 0, 0, 0, 0) != 0) die("FAIL_CLOCK\n", 13);

    /* 3. Verify SIGUSR1 delivery + SIGRET_STUB_VA return. */
    struct k_sigaction sa;
    sa.handler = usr1_handler;
    sa.flags = SA_SIGINFO;
    sa.restorer = 0;
    sa.mask = 0;
    if (sc6(SYS_rt_sigaction, SIGUSR1, (long)&sa, 0, 8, 0, 0) != 0) die("FAIL_SIGACT_USR1\n", 14);
    long pid = sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    if (sc6(SYS_kill, pid, SIGUSR1, 0, 0, 0, 0) != 0 || g_usr1_seen != 1) {
        die("FAIL_SIGUSR1\n", 15);
    }

    /* 4. Verify synchronous SIGSEGV fault handler on inherited slot-0 altstack. */
    sa.handler = segv_handler;
    if (sc6(SYS_rt_sigaction, SIGSEGV, (long)&sa, 0, 8, 0, 0) != 0) die("FAIL_SIGACT_SEGV\n", 16);
    __asm__ volatile(
        "mov x9, xzr\n"
        "ldr x9, [x9]\n"
        ::: "x9", "memory");
    if (g_segv_seen != 1) die("FAIL_SIGSEGV\n", 17);

    /* 5. Verify /proc/self/maps shows [vdso] and hides SIGRET_STUB_VA (3ff8000000). */
    long fd = sc6(SYS_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0, 0, 0);
    if (fd < 0) die("FAIL_OPEN_MAPS\n", 18);
    static char maps_buf[16384];
    u64 total = 0;
    while (total < sizeof(maps_buf) - 1) {
        long n = sc6(SYS_read, fd, (long)(maps_buf + total), (long)(sizeof(maps_buf) - 1 - total), 0, 0, 0);
        if (n <= 0) break;
        total += (u64)n;
    }
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (!buf_contains(maps_buf, total, "[vdso]")) die("FAIL_MAPS_VDSO\n", 19);
    if (buf_contains(maps_buf, total, "3ff8000000-")) die("FAIL_MAPS_SIGRET_LEAK\n", 20);

    /* 6. If BIG_ENV is present, verify all 65536 payload bytes arrived verbatim (large-stack path > 48 KiB). */
    for (int i = 0; envp[i]; i++) {
        if (starts_with(envp[i], "BIG_ENV=")) {
            const char *val = envp[i] + 8;
            for (u64 k = 0; k < 65536; k++) {
                char want = (char)('A' + (k % 26));
                if (val[k] != want) die("FAIL_BIG_ENV_BYTE\n", 21);
            }
            if (val[65536] != '\0') die("FAIL_BIG_ENV_LEN\n", 22);
        }
    }
}

__attribute__((used)) void guest_main(u64 *init_sp) {
    u64 argc = init_sp[0];
    char **argv = (char **)(init_sp + 1);
    char **envp = (char **)(init_sp + 1 + argc + 1);
    u64 *p = (u64 *)envp;
    while (*p != 0) p++;
    u64 *auxv = p + 1;

    if (argc >= 2 && streq(argv[1], "worker")) {
        verify_worker(envp, auxv);
        sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }

    /* Driver mode: spawn 12 sequential workers (exceeding SHM_POOL_CAP=8) to exercise
     * --zygote pre-mapped pages, batched bootstrap, inline/large stack, and SHM pooling. */
    for (int round = 0; round < 12; round++) {
        long pid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (pid < 0) die("FAIL_FORK\n", 30);
        if (pid == 0) {
            char *wargv[3];
            wargv[0] = "/phase2_guest";
            wargv[1] = "worker";
            wargv[2] = 0;
            sc6(SYS_execve, (long)wargv[0], (long)wargv, (long)envp, 0, 0, 0);
            die("FAIL_EXEC\n", 31);
        }
        int status = -1;
        long w = sc6(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
        if (w != pid || status != 0) die("FAIL_WAIT_WORKER\n", 32);
    }
    write_str("OK_PHASE2_12_EXECS\n");
    sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  b guest_main\n");
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).expect("write phase2 guest source");
    compile_freestanding_pie(
        &cc,
        &["-fno-stack-protector"],
        &[&guest_src_path],
        &guest_bin_path,
        "tier3 phase2 guest",
    );

    let _ = std::fs::remove_dir_all(&store_dir);
    let _ = std::fs::remove_dir_all(&empty_dir);
    std::fs::create_dir_all(&empty_dir).expect("create empty tar dir");
    std::fs::copy(&guest_bin_path, empty_dir.join("phase2_guest")).expect("copy guest into rootfs");
    let tar_st = Command::new("tar")
        .args([
            "-czf",
            tar_path.to_str().unwrap(),
            "-C",
            empty_dir.to_str().unwrap(),
            "phase2_guest",
        ])
        .status()
        .expect("tar phase2 rootfs");
    assert!(tar_st.success(), "tar failed");

    let import_st = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args([
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--import",
            tar_path.to_str().unwrap(),
        ])
        .status()
        .expect("import phase2 store");
    assert!(import_st.success(), "store import failed");

    let big_env: String = (0..65536)
        .map(|k| (b'A' + (k % 26) as u8) as char)
        .collect();

    // Test 5 matrix combinations:
    //   1) Zygote prewarm + inline stack + Fast-SVC
    //   2) Direct fallback (APPINE_NATIVE_ZYGOTE=0) + inline stack
    //   3) Zygote prewarm + large (> 48 KiB) stack vm_write fallback + cap=3 (stays native)
    //   4) Direct fallback + large (> 48 KiB) stack + Fast-SVC disabled (seccomp SIGSYS path)
    //   5) Zygote prewarm + APPINE_NATIVE_MAX_PROCS=2 (clean DBT fallback when cap saturates)
    let cases: &[(&str, &[(&str, &str)])] = &[
        (
            "zygote_inline",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_FAST_SVC", "1"),
            ],
        ),
        (
            "direct_inline",
            &[
                ("APPINE_NATIVE_ZYGOTE", "0"),
                ("APPINE_NATIVE_FAST_SVC", "1"),
            ],
        ),
        (
            "zygote_large_stack_cap3_native",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_MAX_PROCS", "3"),
                ("BIG_ENV", big_env.as_str()),
            ],
        ),
        (
            "direct_large_stack_nofastsvc",
            &[
                ("APPINE_NATIVE_ZYGOTE", "0"),
                ("APPINE_NATIVE_FAST_SVC", "0"),
                ("BIG_ENV", big_env.as_str()),
            ],
        ),
        (
            "zygote_cap2_dbt_fallback",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_MAX_PROCS", "2"),
                ("ALLOW_DBT", "1"),
                ("BIG_ENV", big_env.as_str()),
            ],
        ),
    ];

    for (label, extra_env) in cases {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_appine-run"));
        cmd.args([
            "--tier",
            "3",
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--native-guest",
            helper_path.to_str().unwrap(),
        ]);
        for (k, v) in *extra_env {
            cmd.args(["--env", &format!("{k}={v}")]);
        }
        cmd.args(["--", "/phase2_guest"])
            .env("APPINE_NATIVE_EXEC", "1");
        let out = cmd.output().expect("run phase2 case");
        let out_s = stdout(&out);
        let err_s = stderr(&out);
        assert!(
            out.status.success() && out_s.contains("OK_PHASE2_12_EXECS"),
            "phase2 case '{label}' failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
            out.status
        );
    }
}

#[test]
fn tier3_fast_clock_vdso_and_yield_assembly_fast_path() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_fast_clock_vdso_and_yield_assembly_fast_path: no C compiler found"
        );
        return;
    };
    let (_, helper_path) = output("libappine_native_guest_t4b.so");
    let (_, guest_src_base) = output("tier3_t4b_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_t4b_bin");
    let (_, store_dir) = output("tier3_t4b_store");
    let (_, empty_dir) = output("tier3_t4b_empty");
    let (_, tar_base) = output("tier3_t4b_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        store_dir.clone(),
        empty_dir.clone(),
        tar_path.clone(),
    ]);
    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
typedef long i64;

#define SYS_openat          56
#define SYS_close           57
#define SYS_write           64
#define SYS_exit            93
#define SYS_exit_group      94
#define SYS_unshare         97
#define SYS_setitimer       103
#define SYS_clock_gettime   113
#define SYS_clock_getres    114
#define SYS_sched_yield     124
#define SYS_rt_sigaction    134
#define SYS_prctl           167
#define SYS_gettimeofday    169
#define SYS_munmap          215
#define SYS_clone           220
#define SYS_mmap            222
#define SYS_mprotect        226
#define SYS_wait4           260
#define SYS_seccomp         277
#define SYS_memfd_create    279

#define AT_FDCWD            (-100)
#define O_WRONLY            1
#define PROT_READ           1
#define PROT_WRITE          2
#define MAP_PRIVATE         0x02
#define MAP_ANONYMOUS       0x20
#define SIGALRM             14
#define SIGCHLD             17
#define CLONE_NEWTIME       0x00000080UL
#define CLONE_VM            0x00000100UL
#define CLONE_FS            0x00000200UL
#define CLONE_FILES         0x00000400UL
#define CLONE_SIGHAND       0x00000800UL
#define CLONE_THREAD        0x00010000UL
#define ITIMER_REAL         0
#define PR_SET_NO_NEW_PRIVS 38
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_ALLOW   0x7fff0000U
#define SECCOMP_RET_ERRNO   0x00050000U
#define EPERM               1
#define EFAULT              14
#define EINVAL              22

struct timespec { i64 tv_sec; i64 tv_nsec; };
struct timeval  { i64 tv_sec; i64 tv_usec; };
struct timezone { int tz_minuteswest; int tz_dsttime; };
struct itimerval { struct timeval it_interval; struct timeval it_value; };
struct k_sigaction { void (*handler)(int); u64 flags; void (*restorer)(void); u64 mask; };
struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; };
struct sock_fprog  { u16 len; u16 pad[3]; struct sock_filter *filter; };

__attribute__((noinline))
static long generic_sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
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

static void write_str(const char *s) {
    long n = 0;
    while (s[n]) n++;
    generic_sc6(SYS_write, 1, (long)s, n, 0, 0, 0);
}

static void die(const char *msg, int code) {
    write_str(msg);
    generic_sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

/* Assembly helper using a Fast-SVC-rewritten generic `svc #0` site that fills x2..x15 and x18
 * with deterministic canaries, loads `nzcv_in`, executes `svc #0` with (x8=nr, x0=a0, x1=a1),
 * and verifies x1..x15, x18, and NZCV are preserved bit-for-bit. Returns syscall x0 and writes
 * a non-zero bitmask into *bad_mask on any clobber. */
extern long checked_fast_sc2(long nr, long a0, long a1, u64 nzcv_in, u64 *bad_mask);
__asm__(
    ".global checked_fast_sc2\n"
    ".type checked_fast_sc2, %function\n"
    "checked_fast_sc2:\n"
    "  stp x19, x20, [sp, #-64]!\n"
    "  stp x21, x22, [sp, #16]\n"
    "  stp x23, x24, [sp, #32]\n"
    "  stp x25, x30, [sp, #48]\n"
    "  mov x19, x0\n"             /* nr */
    "  mov x20, x1\n"             /* a0 */
    "  mov x21, x2\n"             /* a1 */
    "  mov x22, x3\n"             /* nzcv_in */
    "  mov x23, x4\n"             /* bad_mask ptr */
    "  mov x24, x18\n"            /* save original platform x18 */
    "  mov x8,  x19\n"
    "  mov x0,  x20\n"
    "  mov x1,  x21\n"
    "  mov x2,  #0x202\n"
    "  movk x2, #0x1234, lsl #16\n"
    "  mov x3,  #0x303\n"
    "  mov x4,  #0x404\n"
    "  mov x5,  #0x505\n"
    "  mov x6,  #0x606\n"
    "  mov x7,  #0x707\n"
    "  mov x9,  #0x909\n"
    "  mov x10, #0xa0a\n"
    "  mov x11, #0xb0b\n"
    "  mov x12, #0xc0c\n"
    "  mov x13, #0xd0d\n"
    "  mov x14, #0xe0e\n"
    "  mov x15, #0xf0f\n"
    "  mov x18, #0x818\n"
    "  msr nzcv, x22\n"
    "  svc #0\n"
    "  mrs x25, nzcv\n"
    "  mov x20, x0\n"             /* save syscall return value */
    "  mov x0, #0\n"              /* bad_mask accumulator */
    "  cmp x1, x21\n"
    "  b.eq 1f\n"
    "  orr x0, x0, #(1 << 1)\n"
    "1:\n"
    "  mov x16, #0x202\n"
    "  movk x16, #0x1234, lsl #16\n"
    "  cmp x2, x16\n"
    "  b.eq 2f\n"
    "  orr x0, x0, #(1 << 2)\n"
    "2:\n"
    "  cmp x3,  #0x303\n"
    "  b.eq 3f\n"
    "  orr x0, x0, #(1 << 3)\n"
    "3:\n"
    "  cmp x4,  #0x404\n"
    "  b.eq 4f\n"
    "  orr x0, x0, #(1 << 4)\n"
    "4:\n"
    "  cmp x5,  #0x505\n"
    "  b.eq 5f\n"
    "  orr x0, x0, #(1 << 5)\n"
    "5:\n"
    "  cmp x6,  #0x606\n"
    "  b.eq 6f\n"
    "  orr x0, x0, #(1 << 6)\n"
    "6:\n"
    "  cmp x7,  #0x707\n"
    "  b.eq 7f\n"
    "  orr x0, x0, #(1 << 7)\n"
    "7:\n"
    "  cmp x8,  x19\n"
    "  b.eq 8f\n"
    "  orr x0, x0, #(1 << 8)\n"
    "8:\n"
    "  cmp x9,  #0x909\n"
    "  b.eq 9f\n"
    "  orr x0, x0, #(1 << 9)\n"
    "9:\n"
    "  cmp x10, #0xa0a\n"
    "  b.eq 10f\n"
    "  orr x0, x0, #(1 << 10)\n"
    "10:\n"
    "  cmp x11, #0xb0b\n"
    "  b.eq 11f\n"
    "  orr x0, x0, #(1 << 11)\n"
    "11:\n"
    "  cmp x12, #0xc0c\n"
    "  b.eq 12f\n"
    "  orr x0, x0, #(1 << 12)\n"
    "12:\n"
    "  cmp x13, #0xd0d\n"
    "  b.eq 13f\n"
    "  orr x0, x0, #(1 << 13)\n"
    "13:\n"
    "  cmp x14, #0xe0e\n"
    "  b.eq 14f\n"
    "  orr x0, x0, #(1 << 14)\n"
    "14:\n"
    "  cmp x15, #0xf0f\n"
    "  b.eq 15f\n"
    "  orr x0, x0, #(1 << 15)\n"
    "15:\n"
    "  cmp x18, #0x818\n"
    "  b.eq 16f\n"
    "  orr x0, x0, #(1 << 18)\n"
    "16:\n"
    "  and x25, x25, #0xf0000000\n"
    "  cmp x25, x22\n"
    "  b.eq 17f\n"
    "  orr x0, x0, #(1 << 31)\n"
    "17:\n"
    "  mov x18, x24\n"            /* restore original x18 */
    "  str x0, [x23]\n"
    "  mov x0, x20\n"
    "  ldp x25, x30, [sp, #48]\n"
    "  ldp x23, x24, [sp, #32]\n"
    "  ldp x21, x22, [sp, #16]\n"
    "  ldp x19, x20, [sp], #64\n"
    "  ret\n"
);

static long call_checked(long nr, long a0, long a1, u64 nzcv_in, const char *err_msg, int code) {
    u64 bad = 0;
    long r = checked_fast_sc2(nr, a0, a1, nzcv_in, &bad);
    if (bad != 0) die(err_msg, code);
    return r;
}

static void check_all_fast_paths(u64 unmapped_va, u64 ro_va, u64 rw_to_ro_edge, u64 sigbus_va) {
    /* 1. All 7 vDSO-supported clocks with two distinct NZCV patterns + upper-32-bit x0 noise. */
    static const int clks[7] = { 0, 1, 4, 5, 6, 7, 11 };
    for (int i = 0; i < 7; i++) {
        struct timespec ts = { -1, -1 };
        u64 nz = (i & 1) ? 0x50000000ULL : 0xb0000000ULL;
        long r = call_checked(SYS_clock_gettime, clks[i], (long)&ts, nz, "FAIL_CLK_REGS\n", 10);
        if (r != 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) die("FAIL_CLK_VAL\n", 11);

        struct timespec res = { -1, -1 };
        if (call_checked(SYS_clock_getres, clks[i], (long)&res, nz, "FAIL_RES_REGS\n", 12) != 0 ||
            res.tv_sec < 0 || res.tv_nsec <= 0) {
            die("FAIL_RES_VAL\n", 13);
        }
        if (call_checked(SYS_clock_getres, clks[i], 0, nz, "FAIL_RES_NULL\n", 14) != 0) {
            die("FAIL_RES_NULL_RC\n", 15);
        }
    }

    /* Upper 32 bits of clockid_t must be ignored per Linux int32_t ABI. */
    struct timespec ts_hi = { -1, -1 };
    if (call_checked(SYS_clock_gettime, (long)0x1234567800000001ULL, (long)&ts_hi,
                     0xa0000000ULL, "FAIL_CLK_HI32_REGS\n", 16) != 0 ||
        ts_hi.tv_sec < 0 || ts_hi.tv_nsec < 0 || ts_hi.tv_nsec >= 1000000000L) {
        die("FAIL_CLK_HI32\n", 17);
    }

    /* 2. gettimeofday: all 4 (tv, tz) NULL/non-NULL combinations. */
    struct timeval tv = { -1, -1 };
    struct timezone tz = { 123, 456 };
    if (call_checked(SYS_gettimeofday, (long)&tv, (long)&tz, 0xb0000000ULL, "FAIL_GTOD1_REGS\n", 20) != 0 ||
        tv.tv_usec < 0 || tv.tv_usec >= 1000000L) {
        die("FAIL_GTOD1\n", 21);
    }
    tv.tv_sec = -1; tv.tv_usec = -1;
    if (call_checked(SYS_gettimeofday, (long)&tv, 0, 0x50000000ULL, "FAIL_GTOD2_REGS\n", 22) != 0 ||
        tv.tv_usec < 0 || tv.tv_usec >= 1000000L) {
        die("FAIL_GTOD2\n", 23);
    }
    if (call_checked(SYS_gettimeofday, 0, (long)&tz, 0xc0000000ULL, "FAIL_GTOD3_REGS\n", 24) != 0) {
        die("FAIL_GTOD3\n", 25);
    }
    if (call_checked(SYS_gettimeofday, 0, 0, 0x90000000ULL, "FAIL_GTOD4_REGS\n", 26) != 0) {
        die("FAIL_GTOD4\n", 27);
    }

    /* 3. sched_yield with NZCV & GPR preservation. */
    if (call_checked(SYS_sched_yield, 0, 0, 0xd0000000ULL, "FAIL_YIELD_REGS\n", 28) != 0) {
        die("FAIL_YIELD\n", 29);
    }

    /* 4. Hostile pointers: NULL, < 64KiB, >= 256GiB, straddling 256GiB, unmapped, RO,
     *    RW->RO page boundary, and truncated-file SIGBUS must all return -EFAULT cleanly! */
    u64 bad_ptrs[8] = {
        0ULL,
        0x1000ULL,
        0x4000000000ULL,
        0x3ffffffff8ULL,
        unmapped_va,
        ro_va,
        rw_to_ro_edge,
        sigbus_va,
    };
    for (int i = 0; i < 8; i++) {
        u64 p = bad_ptrs[i];
        u64 nz = (i & 1) ? 0x60000000ULL : 0xe0000000ULL;
        if (call_checked(SYS_clock_gettime, 1, (long)p, nz, "FAIL_CLK_EF_REGS\n", 30) != -EFAULT) {
            die("FAIL_CLK_EFAULT\n", 31);
        }
        if (p != 0ULL) {
            if (call_checked(SYS_clock_getres, 1, (long)p, nz, "FAIL_RES_EF_REGS\n", 32) != -EFAULT) {
                die("FAIL_RES_EFAULT\n", 33);
            }
            if (call_checked(SYS_gettimeofday, (long)p, 0, nz, "FAIL_GTOD_TV_EF_REGS\n", 34) != -EFAULT) {
                die("FAIL_GTOD_TV_EFAULT\n", 35);
            }
            /* For 8-byte timezone, shift the 16-byte RW->RO edge (ro_va - 8) to (ro_va - 4)
             * so the 8-byte write actually straddles into the read-only page. */
            u64 tz_p = (p == rw_to_ro_edge) ? (ro_va - 4ULL) : p;
            if (call_checked(SYS_gettimeofday, (long)&tv, (long)tz_p, nz, "FAIL_GTOD_TZ_EF_REGS\n", 36) != -EFAULT) {
                die("FAIL_GTOD_TZ_EFAULT\n", 37);
            }
            if (call_checked(SYS_gettimeofday, 0, (long)tz_p, nz, "FAIL_GTOD_TZ0_EF_REGS\n", 38) != -EFAULT) {
                die("FAIL_GTOD_TZ0_EFAULT\n", 39);
            }
        }
    }
    /* Edge case for 8-byte timezone straddling 256 GiB. */
    if (call_checked(SYS_gettimeofday, 0, (long)0x3ffffffffcULL, 0x70000000ULL,
                     "FAIL_GTOD_TZ_EDGE_REGS\n", 40) != -EFAULT) {
        die("FAIL_GTOD_TZ_EDGE\n", 41);
    }

    /* 5. CPU-time clocks and invalid clock IDs must fall through to core/kernel. */
    struct timespec cput = { -1, -1 };
    if (call_checked(SYS_clock_gettime, 2, (long)&cput, 0xb0000000ULL, "FAIL_CPUT_PROC\n", 42) != 0 ||
        cput.tv_nsec < 0 || cput.tv_nsec >= 1000000000L) {
        die("FAIL_CPUT_PROC_VAL\n", 43);
    }
    if (call_checked(SYS_clock_gettime, 3, (long)&cput, 0x50000000ULL, "FAIL_CPUT_THR\n", 44) != 0 ||
        cput.tv_nsec < 0 || cput.tv_nsec >= 1000000000L) {
        die("FAIL_CPUT_THR_VAL\n", 45);
    }
    if (call_checked(SYS_clock_gettime, 999, (long)&cput, 0xb0000000ULL, "FAIL_CLK_INV1\n", 46) != -EINVAL) {
        die("FAIL_CLK_EINVAL1\n", 47);
    }
    if (call_checked(SYS_clock_gettime, -1, (long)&cput, 0x50000000ULL, "FAIL_CLK_INV2\n", 48) != -EINVAL) {
        die("FAIL_CLK_EINVAL2\n", 49);
    }
    /* Invalid clock ID with NULL pointer must return -EINVAL (clock checked before pointer). */
    if (call_checked(SYS_clock_gettime, 999, 0, 0xb0000000ULL, "FAIL_CLK_INV3\n", 50) != -EINVAL) {
        die("FAIL_CLK_EINVAL3\n", 51);
    }
}

static volatile int g_alrm_fired;
static void alrm_handler(int sig) {
    (void)sig;
    g_alrm_fired = 1;
}

static volatile int g_worker_done;
static u64 g_mt_unmapped, g_mt_ro, g_mt_edge, g_mt_sigbus;

__attribute__((noinline))
static void worker_entry(void) {
    check_all_fast_paths(g_mt_unmapped, g_mt_ro, g_mt_edge, g_mt_sigbus);
    __atomic_store_n(&g_worker_done, 1, __ATOMIC_RELEASE);
    generic_sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}

/* Raw clone(CLONE_VM|CLONE_THREAD|...) trampoline so child never reads parent stack. */
extern long spawn_thread(u64 flags, void *stack_top, void (*fn)(void));
__asm__(
    ".global spawn_thread\n"
    ".type spawn_thread, %function\n"
    "spawn_thread:\n"
    "  and x1, x1, #~15\n"
    "  sub x1, x1, #16\n"
    "  str x2, [x1]\n"
    "  mov x2, #0\n"
    "  mov x3, #0\n"
    "  mov x4, #0\n"
    "  mov x8, #220\n"
    "  svc #0\n"
    "  cbnz x0, 1f\n"
    "  ldr x9, [sp]\n"
    "  br x9\n"
    "1:\n"
    "  ret\n"
);

void _start(void) {
    /* Prepare hostile memory fixtures: unmapped page, RO page adjacent to RW page, SIGBUS page. */
    long two_pages = generic_sc6(SYS_mmap, 0, 131072, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (two_pages < 0) die("FAIL_MMAP_FIX\n", 1);
    u64 rw_va = (u64)two_pages;
    u64 ro_va = rw_va + 65536ULL; /* 64 KiB covers both 4 KiB and 16 KiB host pages */
    if (generic_sc6(SYS_mprotect, (long)ro_va, 65536, PROT_READ, 0, 0, 0) != 0) {
        die("FAIL_MPROT_RO\n", 2);
    }
    u64 rw_to_ro_edge = ro_va - 8ULL;

    long unmap_base = generic_sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (unmap_base < 0) die("FAIL_MMAP_UNMAP\n", 3);
    if (generic_sc6(SYS_munmap, unmap_base, 65536, 0, 0, 0, 0) != 0) die("FAIL_MUNMAP\n", 4);
    u64 unmapped_va = (u64)unmap_base;

    /* Empty 0-byte memfd mapped RW produces SIGBUS on write. */
    long mfd = generic_sc6(SYS_memfd_create, (long)"sigbus_ts", 0, 0, 0, 0, 0);
    if (mfd < 0) die("FAIL_MEMFD\n", 5);
    long sigbus_map = generic_sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE, mfd, 0);
    generic_sc6(SYS_close, mfd, 0, 0, 0, 0, 0);
    if (sigbus_map < 0) die("FAIL_MMAP_SIGBUS\n", 6);
    u64 sigbus_va = (u64)sigbus_map;

    /* Phase A: Single-threaded vDSO + assembly fast paths. */
    check_all_fast_paths(unmapped_va, ro_va, rw_to_ro_edge, sigbus_va);
    write_str("OK_ST_FAST\n");

    /* Phase B: Async SIGALRM delivered promptly during tight clock_gettime and sched_yield loops. */
    struct k_sigaction sa;
    sa.handler = alrm_handler;
    sa.flags = 0;
    sa.restorer = 0;
    sa.mask = 0;
    if (generic_sc6(SYS_rt_sigaction, SIGALRM, (long)&sa, 0, 8, 0, 0) != 0) {
        die("FAIL_SIGACT_ALRM\n", 55);
    }
    struct itimerval itv;
    itv.it_interval.tv_sec = 0; itv.it_interval.tv_usec = 0;
    itv.it_value.tv_sec = 0;    itv.it_value.tv_usec = 10000; /* 10 ms */
    g_alrm_fired = 0;
    if (generic_sc6(SYS_setitimer, ITIMER_REAL, (long)&itv, 0, 0, 0, 0) != 0) {
        die("FAIL_SETITIMER1\n", 56);
    }
    struct timespec spin_ts;
    for (int i = 0; i < 50000000 && !__atomic_load_n(&g_alrm_fired, __ATOMIC_ACQUIRE); i++) {
        generic_sc6(SYS_clock_gettime, 1, (long)&spin_ts, 0, 0, 0, 0);
    }
    if (!g_alrm_fired) die("FAIL_ALRM_CLOCK\n", 57);

    g_alrm_fired = 0;
    if (generic_sc6(SYS_setitimer, ITIMER_REAL, (long)&itv, 0, 0, 0, 0) != 0) {
        die("FAIL_SETITIMER2\n", 58);
    }
    for (int i = 0; i < 50000000 && !__atomic_load_n(&g_alrm_fired, __ATOMIC_ACQUIRE); i++) {
        generic_sc6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    if (!g_alrm_fired) die("FAIL_ALRM_YIELD\n", 59);
    write_str("OK_ASYNC_KICK\n");

    /* Phase C: HDR_FLAG_TIME_NS_OFFSETS bypasses host vDSO / svc fast path for monotonic clock. */
    long tpid = generic_sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (tpid < 0) die("FAIL_FORK_TIMENS\n", 60);
    if (tpid == 0) {
        struct timespec before;
        if (generic_sc6(SYS_clock_gettime, 1, (long)&before, 0, 0, 0, 0) != 0) {
            die("FAIL_TIMENS_BEFORE\n", 61);
        }
        if (generic_sc6(SYS_unshare, CLONE_NEWTIME, 0, 0, 0, 0, 0) != 0) {
            die("FAIL_UNSHARE_TIMENS\n", 62);
        }
        long tfd = generic_sc6(SYS_openat, AT_FDCWD, (long)"/proc/self/timens_offsets",
                               O_WRONLY, 0, 0, 0);
        if (tfd < 0) die("FAIL_OPEN_TIMENS\n", 63);
        const char off_str[] = "monotonic 3600 0\n";
        if (generic_sc6(SYS_write, tfd, (long)off_str, sizeof(off_str) - 1, 0, 0, 0) !=
            (long)(sizeof(off_str) - 1)) {
            die("FAIL_WRITE_TIMENS\n", 64);
        }
        generic_sc6(SYS_close, tfd, 0, 0, 0, 0, 0);

        long gc = generic_sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (gc < 0) die("FAIL_FORK_TIMENS_GC\n", 65);
        if (gc == 0) {
            struct timespec shifted = { 0, 0 };
            if (call_checked(SYS_clock_gettime, 1, (long)&shifted, 0xb0000000ULL,
                             "FAIL_TIMENS_GC_REGS\n", 66) != 0) {
                die("FAIL_TIMENS_GC_RC\n", 67);
            }
            if (shifted.tv_sec < before.tv_sec + 3500) {
                die("FAIL_TIMENS_NOT_SHIFTED\n", 68);
            }
            generic_sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
        }
        int st = -1;
        if (generic_sc6(SYS_wait4, gc, (long)&st, 0, 0, 0, 0) != gc || st != 0) {
            die("FAIL_WAIT_TIMENS_GC\n", 69);
        }
        generic_sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }
    int tst = -1;
    if (generic_sc6(SYS_wait4, tpid, (long)&tst, 0, 0, 0, 0) != tpid || tst != 0) {
        die("FAIL_WAIT_TIMENS\n", 70);
    }
    write_str("OK_TIMENS_OFFSETS\n");

    /* Phase D: HDR_FLAG_NO_LOCAL_SYSCALLS (guest seccomp) bypasses assembly fast paths. */
    long spid = generic_sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (spid < 0) die("FAIL_FORK_SECCOMP\n", 71);
    if (spid == 0) {
        if (generic_sc6(SYS_prctl, PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0) != 0) {
            die("FAIL_NNP\n", 72);
        }
        /* Reject SYS_clock_gettime (113) and SYS_sched_yield (124) with EPERM. */
        struct sock_filter filt[5] = {
            { 0x20, 0, 0, 0 },                                /* ld [0] (nr) */
            { 0x15, 2, 0, SYS_clock_gettime },                /* jeq 113 -> deny */
            { 0x15, 1, 0, SYS_sched_yield },                  /* jeq 124 -> deny */
            { 0x06, 0, 0, SECCOMP_RET_ALLOW },                /* ret ALLOW */
            { 0x06, 0, 0, SECCOMP_RET_ERRNO | EPERM },        /* ret ERRNO(EPERM) */
        };
        struct sock_fprog prog = { 5, {0, 0, 0}, filt };
        if (generic_sc6(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, (long)&prog, 0, 0, 0) != 0) {
            die("FAIL_SECCOMP_INSTALL\n", 73);
        }
        struct timespec ts;
        if (call_checked(SYS_clock_gettime, 1, (long)&ts, 0xb0000000ULL,
                         "FAIL_SECCOMP_CLK_REGS\n", 74) != -EPERM) {
            die("FAIL_SECCOMP_CLK_BYPASSED\n", 75);
        }
        if (call_checked(SYS_sched_yield, 0, 0, 0x50000000ULL,
                         "FAIL_SECCOMP_YIELD_REGS\n", 76) != -EPERM) {
            die("FAIL_SECCOMP_YIELD_BYPASSED\n", 77);
        }
        generic_sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }
    int sst = -1;
    if (generic_sc6(SYS_wait4, spid, (long)&sst, 0, 0, 0, 0) != spid || sst != 0) {
        die("FAIL_WAIT_SECCOMP\n", 78);
    }
    write_str("OK_NO_LOCAL_SECCOMP\n");

    /* Phase E: Multi-threaded mode (g_ever_multithreaded != 0 -> zero-spill svc #0 path). */
    g_mt_unmapped = unmapped_va;
    g_mt_ro = ro_va;
    g_mt_edge = rw_to_ro_edge;
    g_mt_sigbus = sigbus_va;
    long tstack = generic_sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tstack < 0) die("FAIL_MMAP_TSTACK\n", 80);
    long ctid = spawn_thread(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD,
                             (void *)(tstack + 65536), worker_entry);
    if (ctid < 0) die("FAIL_CLONE_THREAD\n", 81);
    check_all_fast_paths(unmapped_va, ro_va, rw_to_ro_edge, sigbus_va);
    while (!__atomic_load_n(&g_worker_done, __ATOMIC_ACQUIRE)) {
        generic_sc6(SYS_sched_yield, 0, 0, 0, 0, 0, 0);
    }
    write_str("OK_MT_FAST\n");

    generic_sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).expect("write t4b guest source");
    compile_freestanding_pie(
        &cc,
        &["-fno-stack-protector"],
        &[&guest_src_path],
        &guest_bin_path,
        "tier3 t4b guest",
    );

    let _ = std::fs::remove_dir_all(&store_dir);
    let _ = std::fs::remove_dir_all(&empty_dir);
    std::fs::create_dir_all(&empty_dir).expect("create empty tar dir");
    std::fs::copy(&guest_bin_path, empty_dir.join("t4b_guest")).expect("copy guest into rootfs");
    let tar_st = Command::new("tar")
        .args([
            "-czf",
            tar_path.to_str().unwrap(),
            "-C",
            empty_dir.to_str().unwrap(),
            "t4b_guest",
        ])
        .status()
        .expect("tar t4b rootfs");
    assert!(tar_st.success(), "tar failed");
    let import_st = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args([
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--import",
            tar_path.to_str().unwrap(),
        ])
        .status()
        .expect("import t4b store");
    assert!(import_st.success(), "store import failed");

    let cases: &[(&str, &[(&str, &str)])] = &[
        (
            "zygote_fast_svc",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_FAST_SVC", "1"),
            ],
        ),
        (
            "direct_fast_svc",
            &[
                ("APPINE_NATIVE_ZYGOTE", "0"),
                ("APPINE_NATIVE_FAST_SVC", "1"),
            ],
        ),
        (
            "zygote_nofastsvc",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_FAST_SVC", "0"),
            ],
        ),
    ];

    for (label, extra_env) in cases {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_appine-run"));
        cmd.args([
            "--tier",
            "3",
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--native-guest",
            helper_path.to_str().unwrap(),
        ]);
        for (k, v) in *extra_env {
            cmd.args(["--env", &format!("{k}={v}")]);
        }
        cmd.args(["--", "/t4b_guest"])
            .env("APPINE_NATIVE_EXEC", "1");
        let out = cmd.output().expect("run t4b case");
        let out_s = stdout(&out);
        let err_s = stderr(&out);
        assert!(
            out.status.success()
                && out_s.contains("OK_ST_FAST")
                && out_s.contains("OK_ASYNC_KICK")
                && out_s.contains("OK_TIMENS_OFFSETS")
                && out_s.contains("OK_NO_LOCAL_SECCOMP")
                && out_s.contains("OK_MT_FAST"),
            "t4b case '{label}' failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
            out.status
        );
    }
}

/// Exercises T1-b pre-patched sealed `ExecMemfdCache` PIC islands end-to-end across boot
/// segments (`ET_DYN` at `0x04_0000_0000`), runtime `ACT_MAP_FD` libraries matching
/// `should_scan_fast_svc_lib` (`libc.so.*`, including past-EOF `.bss` slack tail), `munmap`
/// island cleanup, hostile `MAP_FIXED_NOREPLACE` island-VA collision fallback (verifying
/// `map_fd_anon_unpatch_exec_locked` restores `svc #0` without clobbering existing pages),
/// async `SIGALRM` kicks inside PIC islands, `fork()` inheritance, library overwrite cache
/// coherence (`EXEC_CACHE_EPOCH`), repeated `execve` reuse, and `APPINE_NATIVE_FAST_SVC=0`.
#[test]
fn tier3_prepatched_exec_memfd_pic_island_and_fallbacks() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_prepatched_exec_memfd_pic_island_and_fallbacks: no C compiler found"
        );
        return;
    };

    let mut temps = Vec::new();
    let (_, helper_path) = output("libappine_native_guest_t1b.so");
    temps.push(helper_path.clone());
    build_native_guest_helper(&cc, &helper_path);

    let lib_src = |magic: u64| {
        format!(
            r#"
#include <stdint.h>

static __attribute__((noinline)) long fast_sc2(long nr, long a0, long a1, uint64_t *nzcv_out) {{
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x9 __asm__("x9") = 0x1122334455667788L;
    register long x10 __asm__("x10") = 0x2233445566778899L;
    register long x18 __asm__("x18") = 0x33445566778899aaL;
    uint64_t nzcv_after = 0;
    uint64_t nzcv_set = 0xa0000000ULL; /* N=1, Z=0, C=1, V=0 */
    __asm__ volatile(
        "msr nzcv, %[nz_in]\n"
        "svc #0\n"
        "mrs %[nz_out], nzcv\n"
        : "+r"(x0), "+r"(x1), "+r"(x9), "+r"(x10), "+r"(x18), [nz_out] "=r"(nzcv_after)
        : "r"(x8), [nz_in] "r"(nzcv_set)
        : "memory", "cc");
    if (x9 != 0x1122334455667788L || x10 != 0x2233445566778899L || x18 != 0x33445566778899aaL) {{
        return -777;
    }}
    if (nzcv_out) *nzcv_out = nzcv_after;
    return x0;
}}

/* Intentionally preceded by `mov x8, #215` (SYS_munmap) so Fast-SVC skips it and leaves
 * raw `svc #0` handled by seccomp SIGSYS. */
static __attribute__((noinline)) long skipped_munmap_einval(void) {{
    register long x0 __asm__("x0") = 0x123L;
    register long x1 __asm__("x1") = 4096L;
    __asm__ volatile(
        "mov x8, #215\n"
        "svc #0\n"
        : "+r"(x0)
        : "r"(x1)
        : "x8", "memory", "cc");
    return x0;
}}

long _start(long arg) {{
    uint64_t nz1 = 0, nz2 = 0, nz3 = 0;
    long pid = fast_sc2(172 /* SYS_getpid */, 0, 0, &nz1);
    if (pid <= 0 || nz1 != 0xa0000000ULL) return -101;
    long ts[2] = {{0, 0}};
    long rc = fast_sc2(113 /* SYS_clock_gettime */, 1 /* CLOCK_MONOTONIC */, (long)ts, &nz2);
    if (rc != 0 || nz2 != 0xa0000000ULL) return -102;
    long ppid = fast_sc2(173 /* SYS_getppid */, 0, 0, &nz3);
    if (ppid < 0 || nz3 != 0xa0000000ULL) return -103;
    long u = skipped_munmap_einval();
    if (u != -22 /* -EINVAL */) return -104;
    return (long)((uint64_t)pid ^ (uint64_t)arg ^ {magic}ULL);
}}
"#
        )
    };

    let lib_v1_path = compile_guest_c(
        &cc,
        "tier3_t1b_libc_v1",
        &[],
        &lib_src(0x1111_2222_3333_4444),
        &mut temps,
    );
    let lib_v2_path = compile_guest_c(
        &cc,
        "tier3_t1b_libc_v2",
        &[],
        &lib_src(0x5555_6666_7777_8888),
        &mut temps,
    );

    const COMMON_SC_AND_MAPS_C: &str = r#"
#include <stdint.h>

static __attribute__((noinline)) long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static int maps_has_rx_at(uint64_t target_va) {
    long fd = sc6(56 /* SYS_openat */, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
    if (fd < 0) return -1;
    static char buf[65536];
    long total = 0;
    for (;;) {
        if (total >= (long)sizeof(buf) - 1) break;
        long n = sc6(63 /* SYS_read */, fd, (long)(buf + total), (long)sizeof(buf) - 1 - total, 0, 0, 0);
        if (n <= 0) break;
        total += n;
    }
    sc6(57 /* SYS_close */, fd, 0, 0, 0, 0, 0);
    buf[total] = '\0';

    long pos = 0;
    while (pos < total) {
        long line_start = pos;
        while (pos < total && buf[pos] != '\n') pos++;
        long line_end = pos;
        if (pos < total) pos++;

        uint64_t start = 0;
        long p = line_start;
        while (p < line_end && buf[p] != '-') {
            char c = buf[p++];
            uint64_t d = (c >= '0' && c <= '9') ? (uint64_t)(c - '0')
                       : (c >= 'a' && c <= 'f') ? (uint64_t)(c - 'a' + 10)
                       : (c >= 'A' && c <= 'F') ? (uint64_t)(c - 'A' + 10) : 16;
            if (d >= 16) { start = 0; break; }
            start = (start << 4) | d;
        }
        if (start != target_va) continue;
        while (p < line_end && buf[p] != ' ') p++;
        while (p < line_end && buf[p] == ' ') p++;
        if (p + 3 <= line_end && buf[p] == 'r' && buf[p + 2] == 'x') {
            return 1;
        }
    }
    return 0;
}
"#;

    let probe_src = format!(
        r#"{COMMON_SC_AND_MAPS_C}
__attribute__((noreturn)) void _start(void) {{
    /* Main static PIE loads at NATIVE_ET_DYN_BASE = 0x04_0000_0000 -> PIC island at 0x03_fe00_0000. */
    long pid = sc6(172 /* SYS_getpid */, 0, 0, 0, 0, 0, 0);
    if (pid <= 0) sc6(94, 41, 0, 0, 0, 0, 0);
    int has_isl = maps_has_rx_at(0x03fe000000ULL);
    if (has_isl < 0) sc6(94, 42, 0, 0, 0, 0, 0);
    sc6(94 /* SYS_exit_group */, has_isl ? 10 : 20, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}}
"#
    );
    let probe_path = compile_guest_c(&cc, "tier3_t1b_probe", &[], &probe_src, &mut temps);

    let driver_src = format!(
        r#"{COMMON_SC_AND_MAPS_C}
static void write_str(const char *s) {{
    long n = 0;
    while (s[n]) n++;
    sc6(64 /* SYS_write */, 1, (long)s, n, 0, 0, 0);
}}

__attribute__((noreturn)) static void fail(int code) {{
    sc6(94 /* SYS_exit_group */, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}}

static int require_maps_has_rx_at(uint64_t target_va) {{
    int r = maps_has_rx_at(target_va);
    if (r < 0) fail(11);
    return r;
}}
"#
    ) + r#"
static uint64_t read_elf_entry_and_size(const char *path, uint64_t *size_out) {
    long fd = sc6(56 /* SYS_openat */, -100, (long)path, 0, 0, 0, 0);
    if (fd < 0) fail(12);
    uint8_t eh[64];
    long n = sc6(63 /* SYS_read */, fd, (long)eh, 64, 0, 0, 0);
    if (n != 64) fail(13);
    long sz = sc6(62 /* SYS_lseek */, fd, 0, 2 /* SEEK_END */, 0, 0, 0);
    sc6(57 /* SYS_close */, fd, 0, 0, 0, 0, 0);
    if (sz <= 64) fail(14);
    *size_out = (uint64_t)sz;
    uint64_t entry = 0;
    for (int i = 7; i >= 0; i--) {
        entry = (entry << 8) | eh[24 + i];
    }
    return entry;
}

static void copy_file(const char *src, const char *dst) {
    long in_fd = sc6(56, -100, (long)src, 0, 0, 0, 0);
    if (in_fd < 0) fail(15);
    long out_fd = sc6(56, -100, (long)dst, 1 | 0x40 | 0x200 /* O_WRONLY|O_CREAT|O_TRUNC */, 0755, 0, 0);
    if (out_fd < 0) fail(16);
    static uint8_t buf[16384];
    for (;;) {
        long n = sc6(63, in_fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n < 0) fail(17);
        if (n == 0) break;
        long off = 0;
        while (off < n) {
            long w = sc6(64, out_fd, (long)(buf + off), n - off, 0, 0, 0);
            if (w <= 0) fail(18);
            off += w;
        }
    }
    sc6(57, in_fd, 0, 0, 0, 0, 0);
    sc6(57, out_fd, 0, 0, 0, 0, 0);
}

static volatile int g_alrm_cnt = 0;

static void sigalrm_handler(int sig) {
    (void)sig;
    g_alrm_cnt++;
}

struct k_sigaction {
    void (*sa_handler)(int);
    uint64_t sa_flags;
    void (*sa_restorer)(void);
    uint64_t sa_mask;
};

struct k_itimerval {
    long it_interval_sec;
    long it_interval_usec;
    long it_value_sec;
    long it_value_usec;
};

static int run_probe_child(int expect_fast_svc) {
    long pid = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
    if (pid < 0) fail(70);
    if (pid == 0) {
        char *argv[2] = { "/t1b_probe", 0 };
        char *envp_fast[1] = { 0 };
        char *envp_nofast[2] = { "APPINE_NATIVE_FAST_SVC=0", 0 };
        sc6(221 /* SYS_execve */, (long)"/t1b_probe", (long)argv,
            (long)(expect_fast_svc ? envp_fast : envp_nofast), 0, 0, 0);
        fail(71);
    }
    int status = 0;
    long wr = sc6(260 /* SYS_wait4 */, pid, (long)&status, 0, 0, 0, 0);
    if (wr != pid) fail(72);
    if ((status & 0x7f) != 0) fail(73);
    return (status >> 8) & 0xff;
}

__attribute__((noreturn)) void _start(void) {
    /* Determine whether Fast-SVC is expected from our own boot PIC island at 0x03fe000000. */
    int boot_has_isl = require_maps_has_rx_at(0x03fe000000ULL);
    if (boot_has_isl) {
        write_str("BOOT_PIC_YES\n");
    } else {
        write_str("BOOT_PIC_NO\n");
    }

    long my_pid = sc6(172 /* SYS_getpid */, 0, 0, 0, 0, 0, 0);
    if (my_pid <= 0) fail(20);

    /* 1. Runtime ACT_MAP_FD of /lib/libc.so.99 with +32 KiB .bss slack tail. */
    uint64_t lib_sz = 0;
    uint64_t lib_entry = read_elf_entry_and_size("/lib/libc.so.99", &lib_sz);
    uint64_t map_len = ((lib_sz + 0xffffULL) & ~0xffffULL) + 32768ULL;
    long fd = sc6(56, -100, (long)"/lib/libc.so.99", 0, 0, 0, 0);
    if (fd < 0) fail(21);
    long base = sc6(222 /* SYS_mmap */, 0, (long)map_len, 5 /* PROT_READ|PROT_EXEC */,
                    2 /* MAP_PRIVATE */, fd, 0);
    if (base < 0) fail(22);

    uint64_t expected_isl = (uint64_t)base - (32ULL << 20);
    int lib_has_isl = require_maps_has_rx_at(expected_isl);
    if (lib_has_isl != boot_has_isl) fail(23);

    typedef long (*lib_fn_t)(long);
    lib_fn_t fn = (lib_fn_t)(uintptr_t)((uint64_t)base + lib_entry);
    long got = fn(0x1234L);
    long want_v1 = (long)((uint64_t)my_pid ^ 0x1234ULL ^ 0x1111222233334444ULL);
    if (got != want_v1) fail(24);
    write_str("OK_ACT_MAP_FD_PIC\n");

    /* 2. Async SIGALRM kick stress inside PIC-island calls. */
    struct k_sigaction sa;
    sa.sa_handler = sigalrm_handler;
    sa.sa_flags = 0x10000000ULL /* SA_RESTART */;
    sa.sa_restorer = 0;
    sa.sa_mask = 0;
    if (sc6(134 /* SYS_rt_sigaction */, 14 /* SIGALRM */, (long)&sa, 0, 8, 0, 0) != 0) fail(25);
    struct k_itimerval it = { 0, 500, 0, 500 };
    if (sc6(103 /* SYS_setitimer */, 0, (long)&it, 0, 0, 0, 0) != 0) fail(26);
    for (int iter = 0; iter < 4000; iter++) {
        if (fn((long)iter) != (long)((uint64_t)my_pid ^ (uint64_t)iter ^ 0x1111222233334444ULL)) {
            fail(27);
        }
        if (g_alrm_cnt >= 5 && iter >= 500) break;
    }
    struct k_itimerval dis = { 0, 0, 0, 0 };
    sc6(103, 0, (long)&dis, 0, 0, 0, 0);
    if (g_alrm_cnt == 0) fail(28);
    write_str("OK_PIC_SIGALRM\n");

    /* 3. fork() inherits PIC-mapped library + island + SIGRET_STUB_VA+64. */
    long cpid = sc6(220 /* SYS_clone */, 17 /* SIGCHLD */, 0, 0, 0, 0, 0);
    if (cpid < 0) fail(30);
    if (cpid == 0) {
        long child_pid = sc6(172, 0, 0, 0, 0, 0, 0);
        long cgot = fn(0x5678L);
        long cwant = (long)((uint64_t)child_pid ^ 0x5678ULL ^ 0x1111222233334444ULL);
        sc6(94, (cgot == cwant) ? 0 : 31, 0, 0, 0, 0, 0);
    }
    int wst = 0;
    if (sc6(260, cpid, (long)&wst, 0, 0, 0, 0) != cpid || wst != 0) fail(32);
    write_str("OK_PIC_FORK\n");

    /* 4. munmap cleans up the PIC island completely. */
    if (sc6(215 /* SYS_munmap */, base, (long)map_len, 0, 0, 0, 0) != 0) fail(33);
    if (require_maps_has_rx_at(expected_isl)) fail(34);
    write_str("OK_PIC_MUNMAP\n");

    /* 5. Hostile island-VA collision: pre-occupy target - 32 MiB with an RW sentinel page, then
     *    MAP_FIXED /lib/libc.so.99 at target. Helper must leave sentinel intact and fall back
     *    to unpatch + nearby anon island transparently. */
    uint64_t target = 0x3500000000ULL;
    uint64_t sentinel_va = target - (32ULL << 20);
    long sent = sc6(222, (long)sentinel_va, 65536, 3 /* PROT_READ|PROT_WRITE */,
                    0x32 /* MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED */, -1, 0);
    if (sent != (long)sentinel_va) fail(40);
    volatile uint64_t *sent_ptr = (volatile uint64_t *)(uintptr_t)sentinel_va;
    *sent_ptr = 0xDEADBEEFCAFEBABEULL;

    long fixed_base = sc6(222, (long)target, (long)map_len, 5 /* PROT_READ|PROT_EXEC */,
                          0x12 /* MAP_PRIVATE|MAP_FIXED */, fd, 0);
    if (fixed_base != (long)target) fail(41);
    if (*sent_ptr != 0xDEADBEEFCAFEBABEULL) fail(42);
    lib_fn_t fn_fixed = (lib_fn_t)(uintptr_t)(target + lib_entry);
    if (fn_fixed(0x9999L) != (long)((uint64_t)my_pid ^ 0x9999ULL ^ 0x1111222233334444ULL)) {
        fail(43);
    }
    if (sc6(215, (long)target, (long)map_len, 0, 0, 0, 0) != 0) fail(44);
    if (sc6(215, (long)sentinel_va, 65536, 0, 0, 0, 0) != 0) fail(45);
    sc6(57, fd, 0, 0, 0, 0, 0);
    write_str("OK_COLLISION_FALLBACK\n");

    /* 6. Overwrite /lib/libc.so.99 with v2 -> EXEC_CACHE_EPOCH invalidates cached pre-patched
     *    memfd and executes v2 immediately. */
    copy_file("/lib/libc.so.99_v2", "/lib/libc.so.99");
    uint64_t lib2_sz = 0;
    uint64_t lib2_entry = read_elf_entry_and_size("/lib/libc.so.99", &lib2_sz);
    uint64_t map2_len = ((lib2_sz + 0xffffULL) & ~0xffffULL) + 32768ULL;
    long fd2 = sc6(56, -100, (long)"/lib/libc.so.99", 0, 0, 0, 0);
    if (fd2 < 0) fail(50);
    long base2 = sc6(222, 0, (long)map2_len, 5, 2, fd2, 0);
    if (base2 < 0) fail(51);
    lib_fn_t fn2 = (lib_fn_t)(uintptr_t)((uint64_t)base2 + lib2_entry);
    long want_v2 = (long)((uint64_t)my_pid ^ 0x4242ULL ^ 0x5555666677778888ULL);
    if (fn2(0x4242L) != want_v2) fail(52);
    /* Dirty store file must bypass ExecMemfdCache rather than serving stale v1 PIC memfd. */
    if (require_maps_has_rx_at((uint64_t)base2 - (32ULL << 20))) fail(53);
    sc6(215, base2, (long)map2_len, 0, 0, 0, 0);
    sc6(57, fd2, 0, 0, 0, 0, 0);
    write_str("OK_CACHE_COHERENCE\n");

    /* 7. Repeated execve of /t1b_probe verifies cached pre-patched boot segment reuse. */
    int rc1 = run_probe_child(boot_has_isl);
    int rc2 = run_probe_child(boot_has_isl);
    int want_rc = boot_has_isl ? 10 : 20;
    if (rc1 != want_rc || rc2 != want_rc) fail(60);
    write_str("OK_EXEC_REUSE\n");

    sc6(94, 0, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}
"#;
    let driver_path = compile_guest_c(&cc, "tier3_t1b_driver", &[], &driver_src, &mut temps);

    let (_, stage_dir) = output("t1b_stage");
    let (_, tar_base) = output("t1b_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    temps.push(stage_dir.clone());
    temps.push(tar_path.clone());
    let _ = std::fs::remove_dir_all(&stage_dir);
    std::fs::create_dir_all(stage_dir.join("lib")).unwrap();
    for (rel, src) in [
        ("t1b_driver", &driver_path),
        ("t1b_probe", &probe_path),
        ("lib/libc.so.99", &lib_v1_path),
        ("lib/libc.so.99_v2", &lib_v2_path),
    ] {
        let dst = stage_dir.join(rel);
        std::fs::copy(src, &dst).unwrap();
        let mut perms = std::fs::metadata(&dst).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(&dst, perms).unwrap();
    }
    let tar_st = Command::new("tar")
        .args([
            "-czf",
            tar_path.to_str().unwrap(),
            "-C",
            stage_dir.to_str().unwrap(),
            "t1b_driver",
            "t1b_probe",
            "lib",
        ])
        .status()
        .expect("tar t1b rootfs");
    assert!(tar_st.success(), "tar failed");

    type T1bCase<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str);
    let cases: &[T1bCase<'_>] = &[
        (
            "zygote_fast_svc",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_FAST_SVC", "1"),
            ],
            "BOOT_PIC_YES",
        ),
        (
            "direct_fast_svc",
            &[
                ("APPINE_NATIVE_ZYGOTE", "0"),
                ("APPINE_NATIVE_FAST_SVC", "1"),
            ],
            "BOOT_PIC_YES",
        ),
        (
            "zygote_nofastsvc",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_FAST_SVC", "0"),
            ],
            "BOOT_PIC_NO",
        ),
    ];

    for (label, extra_env, want_boot) in cases {
        let (_, store_dir) = output(&format!("t1b_store_{label}"));
        temps.push(store_dir.clone());
        let _ = std::fs::remove_dir_all(&store_dir);
        let import_st = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args([
                "--rootfs",
                store_dir.to_str().unwrap(),
                "--import",
                tar_path.to_str().unwrap(),
            ])
            .status()
            .expect("import t1b store");
        assert!(import_st.success(), "import t1b store failed for {label}");

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_appine-run"));
        cmd.args([
            "--tier",
            "3",
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--native-guest",
            helper_path.to_str().unwrap(),
        ]);
        for (k, v) in *extra_env {
            cmd.args(["--env", &format!("{k}={v}")]);
        }
        cmd.args(["--", "/t1b_driver"])
            .env("APPINE_NATIVE_EXEC", "1");
        let out = cmd.output().expect("run t1b case");
        let out_s = stdout(&out);
        let err_s = stderr(&out);
        assert!(
            out.status.success()
                && out_s.contains(want_boot)
                && out_s.contains("OK_ACT_MAP_FD_PIC")
                && out_s.contains("OK_PIC_SIGALRM")
                && out_s.contains("OK_PIC_FORK")
                && out_s.contains("OK_PIC_MUNMAP")
                && out_s.contains("OK_COLLISION_FALLBACK")
                && out_s.contains("OK_CACHE_COHERENCE")
                && out_s.contains("OK_EXEC_REUSE"),
            "t1b case '{label}' failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
            out.status
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
struct Tier3TempFiles(Vec<PathBuf>);

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
impl Drop for Tier3TempFiles {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = std::fs::remove_dir_all(p);
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Builds the native guest helper, compiles a static musl-gcc guest binary, and imports it into
/// a temporary Appine rootfs store at `/<bin_name>`. Returns `None` if C / musl-gcc is missing.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn build_tier3_musl_rootfs(
    tag: &str,
    bin_name: &str,
    src: &str,
) -> Option<(Tier3TempFiles, PathBuf, PathBuf)> {
    let Some(cc) = find_c_compiler() else {
        eprintln!("skipping {tag}: no C compiler");
        return None;
    };
    let (_, helper_path) = output(&format!("{tag}_helper"));
    let (_, src_base) = output(&format!("{tag}_src"));
    let src_path = src_base.with_extension("c");
    let (_, bin_path) = output(&format!("{tag}_bin"));
    let (_, stage_dir) = output(&format!("{tag}_stage"));
    let (_, tar_base) = output(&format!("{tag}_tar"));
    let tar_path = tar_base.with_extension("tar.gz");
    let (_, store_dir) = output(&format!("{tag}_store"));
    let cleanup = Tier3TempFiles(vec![
        helper_path.clone(),
        src_path.clone(),
        bin_path.clone(),
        stage_dir.clone(),
        tar_path.clone(),
        store_dir.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);
    std::fs::write(&src_path, src).unwrap();
    let st = Command::new("musl-gcc")
        .args([
            "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-o",
        ])
        .arg(&bin_path)
        .arg(&src_path)
        .status();
    let Ok(st) = st else {
        eprintln!("skipping {tag}: musl-gcc not found");
        return None;
    };
    assert!(st.success(), "compiling {tag} guest failed");

    let _ = std::fs::remove_dir_all(&stage_dir);
    std::fs::create_dir_all(&stage_dir).unwrap();
    let dst = stage_dir.join(bin_name);
    std::fs::copy(&bin_path, &dst).unwrap();
    let mut perms = std::fs::metadata(&dst).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&dst, perms).unwrap();
    let tar_st = Command::new("tar")
        .args([
            "-czf",
            tar_path.to_str().unwrap(),
            "-C",
            stage_dir.to_str().unwrap(),
            bin_name,
        ])
        .status()
        .expect("tar rootfs");
    assert!(tar_st.success(), "tar failed for {tag}");
    let _ = std::fs::remove_dir_all(&store_dir);
    let import_st = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args([
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--import",
            tar_path.to_str().unwrap(),
        ])
        .status()
        .expect("import rootfs store");
    assert!(import_st.success(), "store import failed for {tag}");
    Some((cleanup, helper_path, store_dir))
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn tier3_fast_svc_guest_vdso_clocks_and_mremap() {
    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <elf.h>

struct sock_filter { uint16_t code; uint8_t jt; uint8_t jf; uint32_t k; };
struct sock_fprog { uint16_t len; struct sock_filter *filter; };
#define BPF_LD   0x00
#define BPF_JMP  0x05
#define BPF_RET  0x06
#define BPF_W    0x00
#define BPF_ABS  0x20
#define BPF_JEQ  0x10
#define BPF_K    0x00
#define BPF_STMT(code, k) { (uint16_t)(code), 0, 0, (uint32_t)(k) }
#define BPF_JUMP(code, k, jt, jf) { (uint16_t)(code), (uint8_t)(jt), (uint8_t)(jf), (uint32_t)(k) }
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_RET_ERRNO       0x00050000U
#define SECCOMP_RET_ALLOW       0x7fff0000U

typedef int (*vdso_cg_fn)(clockid_t, struct timespec *);
typedef int (*vdso_gtod_fn)(struct timeval *, struct timezone *);
typedef int (*vdso_res_fn)(clockid_t, struct timespec *);

static vdso_cg_fn g_vdso_cg = NULL;
static vdso_gtod_fn g_vdso_gtod = NULL;
static vdso_res_fn g_vdso_res = NULL;
static uintptr_t g_vdso_base = 0;

static void resolve_guest_vdso(uintptr_t base, vdso_cg_fn *cg, vdso_gtod_fn *gtod, vdso_res_fn *res) {
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)base;
    const Elf64_Phdr *ph = (const Elf64_Phdr *)(base + eh->e_phoff);
    const Elf64_Dyn *dyn = NULL;
    uintptr_t bias = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD) bias = base + ph[i].p_offset - ph[i].p_vaddr;
        if (ph[i].p_type == PT_DYNAMIC) dyn = (const Elf64_Dyn *)(base + ph[i].p_offset);
    }
    const char *strtab = NULL;
    const Elf64_Sym *symtab = NULL;
    const uint32_t *hash = NULL;
    const uint32_t *gnu_hash = NULL;
    for (const Elf64_Dyn *d = dyn; d && d->d_tag != DT_NULL; d++) {
        if (d->d_tag == DT_STRTAB) strtab = (const char *)(d->d_un.d_ptr + bias);
        if (d->d_tag == DT_SYMTAB) symtab = (const Elf64_Sym *)(d->d_un.d_ptr + bias);
        if (d->d_tag == DT_HASH) hash = (const uint32_t *)(d->d_un.d_ptr + bias);
        if (d->d_tag == DT_GNU_HASH) gnu_hash = (const uint32_t *)(d->d_un.d_ptr + bias);
    }
    uint32_t nsyms = 0;
    if (hash) {
        nsyms = hash[1];
    } else if (gnu_hash) {
        uint32_t nb = gnu_hash[0], symoff = gnu_hash[1], bsz = gnu_hash[2];
        const uint32_t *buckets = (const uint32_t *)((const uint8_t *)(gnu_hash + 4) + (size_t)bsz * 8);
        const uint32_t *chains = buckets + nb;
        uint32_t last = 0;
        for (uint32_t i = 0; i < nb; i++) if (buckets[i] > last) last = buckets[i];
        if (last >= symoff) {
            uint32_t idx = last;
            while ((chains[idx - symoff] & 1u) == 0u) idx++;
            nsyms = idx + 1u;
        } else {
            nsyms = symoff;
        }
    }
    *cg = NULL; *gtod = NULL; *res = NULL;
    for (uint32_t i = 1; i < nsyms; i++) {
        if (symtab[i].st_shndx == SHN_UNDEF) continue;
        const char *name = strtab + symtab[i].st_name;
        uintptr_t addr = symtab[i].st_value + bias;
        if (strcmp(name, "__kernel_clock_gettime") == 0) *cg = (vdso_cg_fn)addr;
        else if (strcmp(name, "__kernel_gettimeofday") == 0) *gtod = (vdso_gtod_fn)addr;
        else if (strcmp(name, "__kernel_clock_getres") == 0) *res = (vdso_res_fn)addr;
    }
}

static volatile int g_alrms = 0;
static void on_alrm(int sig) { (void)sig; g_alrms++; }

static void *mt_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    struct timespec prev = { 0, 0 }, cur = { 0, 0 };
    if (g_vdso_cg(CLOCK_MONOTONIC, &prev) != 0) return (void *)1;
    for (int i = 0; i < 2000; i++) {
        if (g_vdso_cg(CLOCK_MONOTONIC, &cur) != 0) return (void *)2;
        if (cur.tv_sec < prev.tv_sec ||
            (cur.tv_sec == prev.tv_sec && cur.tv_nsec < prev.tv_nsec)) {
            return (void *)3;
        }
        prev = cur;
    }
    struct timeval tv = { 0, 0 };
    if (g_vdso_gtod(&tv, NULL) != 0 || tv.tv_usec < 0 || tv.tv_usec >= 1000000) return (void *)4;
    struct timespec res = { 0, 0 };
    if (g_vdso_res(CLOCK_MONOTONIC, &res) != 0 || res.tv_nsec <= 0) return (void *)5;

    if (id == 0) {
        /* Hostile pointers in MT mode must return -EFAULT without crashing helper. */
        void *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (ro == MAP_FAILED) return (void *)6;
        uintptr_t bads[] = { 0, 0x1000, 0x3ff8000000ULL, 0x4000000000ULL, (uintptr_t)ro };
        for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
            if (g_vdso_cg(CLOCK_MONOTONIC, (struct timespec *)bads[i]) != -EFAULT) return (void *)7;
            if (bads[i] != 0) {
                if (g_vdso_gtod((struct timeval *)bads[i], NULL) != -EFAULT) return (void *)8;
                if (g_vdso_gtod(NULL, (void *)bads[i]) != -EFAULT) return (void *)8;
            }
        }
        munmap(ro, 4096);

        /* Hostile guard-page stack directly below SP ((sp & 0xfff) < 512) exercises
         * fast_vdso_mt_probe_sp fault recovery -> clean svc #0 fallback without crashing! */
        size_t ps = (size_t)sysconf(_SC_PAGESIZE);
        uint8_t *st = mmap(NULL, 2 * ps, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (st == MAP_FAILED) return (void *)9;
        if (mprotect(st, ps, PROT_NONE) != 0) return (void *)10;
        /* Put SP at st + ps + 256 so stub_i's [sp-160..sp) succeeds on page 1 while
         * sp - 512 probes into the PROT_NONE guard page 0! */
        uintptr_t edge_sp = (uintptr_t)(st + ps + 256);
        struct timespec ets = { -1, -1 };
        long erc = -1;
        __asm__ volatile(
            "mov x19, sp\n"
            "mov sp, %[esp]\n"
            "mov w0, #1\n"
            "mov x1, %[ts]\n"
            "blr %[fn]\n"
            "mov sp, x19\n"
            "mov %[rc], x0\n"
            : [rc] "=r"(erc)
            : [esp] "r"(edge_sp), [ts] "r"(&ets), [fn] "r"(g_vdso_cg)
            : "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
              "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x30", "cc", "memory");
        munmap(st, 2 * ps);
        if (erc != 0 || ets.tv_nsec < 0 || ets.tv_nsec >= 1000000000L) return (void *)11;

        /* Measure 100k MT [vdso] clock_gettime calls to verify T6-b speedup. */
        struct timespec t0 = { 0, 0 }, t1 = { 0, 0 }, tmp = { 0, 0 };
        g_vdso_cg(CLOCK_MONOTONIC, &t0);
        for (int i = 0; i < 100000; i++) {
            if (g_vdso_cg(CLOCK_MONOTONIC, &tmp) != 0) return (void *)12;
        }
        g_vdso_cg(CLOCK_MONOTONIC, &t1);
        long long mt_ns =
            (long long)(t1.tv_sec - t0.tv_sec) * 1000000000LL + (t1.tv_nsec - t0.tv_nsec);
        printf("VDSO_MT_100K_NS=%lld\n", mt_ns);
    }
    return NULL;
}

static int find_vdso_range(uintptr_t *s_out, uintptr_t *e_out) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "[vdso]")) {
            unsigned long s = 0, e = 0;
            if (sscanf(line, "%lx-%lx", &s, &e) == 2) {
                *s_out = (uintptr_t)s;
                *e_out = (uintptr_t)e;
                found = 1;
                break;
            }
        }
    }
    fclose(f);
    return found;
}

int main(int argc, char **argv) {
    int expect_patched = (argc > 1 && strcmp(argv[1], "patched") == 0);
    g_vdso_base = (uintptr_t)getauxval(AT_SYSINFO_EHDR);
    if (!g_vdso_base) { fprintf(stderr, "no AT_SYSINFO_EHDR\n"); return 1; }
    resolve_guest_vdso(g_vdso_base, &g_vdso_cg, &g_vdso_gtod, &g_vdso_res);
    if (!g_vdso_cg || !g_vdso_gtod || !g_vdso_res) {
        fprintf(stderr, "failed to resolve vDSO clock symbols\n");
        return 2;
    }

    /* 1. Verify patched branch vs pristine svc #0 at entry + 4. */
    uintptr_t fns[3] = { (uintptr_t)g_vdso_cg, (uintptr_t)g_vdso_gtod, (uintptr_t)g_vdso_res };
    for (int i = 0; i < 3; i++) {
        uint32_t w = *(const uint32_t *)(fns[i] + 4);
        if (expect_patched) {
            if ((w & 0xfc000000u) != 0x14000000u) {
                fprintf(stderr, "vdso fn %d +4 not branch: 0x%x\n", i, w);
                return 3;
            }
            int32_t imm26 = (int32_t)(w << 6) >> 6;
            uintptr_t target = (fns[i] + 4) + ((intptr_t)imm26 << 2);
            uintptr_t expected = 0x3ff8000000ULL + 128ULL + (uintptr_t)i * 32ULL;
            if (target != expected) {
                fprintf(stderr, "vdso fn %d branch target 0x%lx != 0x%lx\n",
                        i, (unsigned long)target, (unsigned long)expected);
                return 4;
            }
        } else {
            if (w != 0xd4000001u) {
                fprintf(stderr, "vdso fn %d +4 not svc #0: 0x%x\n", i, w);
                return 5;
            }
        }
    }
    printf("OK_INSNS\n");

    /* 2. All 7 vDSO clocks + non-vDSO CPUTIME + invalid clock + hostile pointers. */
    const clockid_t clocks[7] = {
        CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW,
        CLOCK_REALTIME_COARSE, CLOCK_MONOTONIC_COARSE, CLOCK_BOOTTIME, CLOCK_TAI
    };
    for (int i = 0; i < 7; i++) {
        struct timespec ts = { -1, -1 };
        if (g_vdso_cg(clocks[i], &ts) != 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) {
            fprintf(stderr, "vdso clock_gettime(%d) failed\n", clocks[i]);
            return 6;
        }
        struct timespec res = { -1, -1 };
        if (g_vdso_res(clocks[i], &res) != 0 || res.tv_nsec <= 0) {
            fprintf(stderr, "vdso clock_getres(%d) failed\n", clocks[i]);
            return 7;
        }
    }
    if (g_vdso_res(CLOCK_MONOTONIC, NULL) != 0) return 8;
    struct timespec cput = { -1, -1 };
    if (g_vdso_cg(CLOCK_PROCESS_CPUTIME_ID, &cput) != 0 || cput.tv_nsec < 0) return 9;
    if (g_vdso_cg(99, &cput) != -EINVAL) return 10;

    void *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro == MAP_FAILED) return 11;
    uintptr_t bads[] = { 0, 0x1000, 0x3ff8000000ULL, 0x4000000000ULL, (uintptr_t)ro };
    for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
        if (g_vdso_cg(CLOCK_MONOTONIC, (struct timespec *)bads[i]) != -EFAULT) {
            fprintf(stderr, "bad ptr %zu did not return -EFAULT\n", i);
            return 12;
        }
        if (bads[i] != 0 && g_vdso_gtod((struct timeval *)bads[i], NULL) != -EFAULT) {
            return 13;
        }
        if (bads[i] != 0 && g_vdso_res(CLOCK_MONOTONIC, (struct timespec *)bads[i]) != -EFAULT) {
            return 14;
        }
    }
    munmap(ro, 4096);
    struct timeval tv = { -1, -1 };
    struct timezone tz = { 123, 456 };
    if (g_vdso_gtod(&tv, &tz) != 0 || tv.tv_usec < 0 || tv.tv_usec >= 1000000) return 15;
    if (g_vdso_gtod(NULL, NULL) != 0) return 16;
    printf("OK_CLOCKS_AND_HOSTILE\n");

    /* 3. Speed probe: 100k vDSO clock_gettime calls. */
    struct timespec t0, t1, tmp;
    g_vdso_cg(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < 100000; i++) {
        if (g_vdso_cg(CLOCK_MONOTONIC, &tmp) != 0) return 17;
    }
    g_vdso_cg(CLOCK_MONOTONIC, &t1);
    long long ns = (t1.tv_sec - t0.tv_sec) * 1000000000LL + (t1.tv_nsec - t0.tv_nsec);
    printf("VDSO_100K_NS=%lld\n", ns);

    /* 4. Async SIGALRM kick stress during tight vDSO loop. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_alrm;
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGALRM, &sa, NULL) != 0) return 18;
    struct itimerval it = { { 0, 500 }, { 0, 500 } };
    if (setitimer(ITIMER_REAL, &it, NULL) != 0) return 19;
    for (int i = 0; i < 200000 && g_alrms < 5; i++) {
        if (g_vdso_cg(CLOCK_MONOTONIC, &tmp) != 0) return 20;
    }
    struct itimerval dis = { { 0, 0 }, { 0, 0 } };
    setitimer(ITIMER_REAL, &dis, NULL);
    if (g_alrms == 0) return 21;
    printf("OK_SIGALRM\n");

    /* 5. CLONE_NEWTIME timens_offsets child: HDR_FLAG_TIME_NS_OFFSETS routes to kernel. */
    pid_t tpid = fork();
    if (tpid < 0) return 22;
    if (tpid == 0) {
        struct timespec before = { 0, 0 }, after = { 0, 0 };
        if (g_vdso_cg(CLOCK_MONOTONIC, &before) != 0) _exit(30);
        if (syscall(SYS_unshare, 0x80 /* CLONE_NEWTIME */) != 0) _exit(31);
        int tfd = open("/proc/self/timens_offsets", O_WRONLY);
        if (tfd < 0) _exit(32);
        const char off_str[] = "monotonic 37 0\n";
        if (write(tfd, off_str, sizeof(off_str) - 1) != (ssize_t)(sizeof(off_str) - 1)) _exit(38);
        close(tfd);
        pid_t c2 = fork();
        if (c2 < 0) _exit(33);
        if (c2 == 0) {
            if (g_vdso_cg(CLOCK_MONOTONIC, &after) != 0) _exit(34);
            long diff = after.tv_sec - before.tv_sec;
            _exit((diff >= 36 && diff <= 42) ? 0 : 35);
        }
        int st = 0;
        if (waitpid(c2, &st, 0) != c2 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) _exit(36);
        _exit(0);
    }
    int tst = 0;
    if (waitpid(tpid, &tst, 0) != tpid || !WIFEXITED(tst) || WEXITSTATUS(tst) != 0) {
        fprintf(stderr, "timens child failed: status=0x%x\n", tst);
        return 23;
    }
    printf("OK_TIMENS\n");

    /* 6. Guest seccomp-bpf child: vDSO CLOCK_MONOTONIC must bypass filter via exact ret_pc,
     *    while raw SYS_clock_gettime and vDSO CLOCK_PROCESS_CPUTIME_ID must fail -EPERM. */
    pid_t spid = fork();
    if (spid < 0) return 24;
    if (spid == 0) {
        struct sock_filter flt[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0 /* offsetof(seccomp_data, nr) */),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_gettime, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = 4, .filter = flt };
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(40);
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) _exit(41);
        struct timespec ts = { 0, 0 };
        if (g_vdso_cg(CLOCK_MONOTONIC, &ts) != 0) _exit(42);
        errno = 0;
        if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts) != -1 || errno != EPERM) _exit(43);
        if (g_vdso_cg(CLOCK_PROCESS_CPUTIME_ID, &ts) != -EPERM) _exit(44);
        _exit(0);
    }
    int sst = 0;
    if (waitpid(spid, &sst, 0) != spid || !WIFEXITED(sst) || WEXITSTATUS(sst) != 0) {
        fprintf(stderr, "seccomp child failed: status=0x%x\n", sst);
        return 25;
    }
    printf("OK_SECCOMP_RET_PC\n");

    /* 7. mremap([vdso]) to a far-away VA (>128 MiB away): must unpatch to svc #0 and keep
     *    clock calls + MADV_DONTNEED working cleanly. */
    pid_t mpid = fork();
    if (mpid < 0) return 26;
    if (mpid == 0) {
        uintptr_t v0 = 0, v0_end = 0;
        if (!find_vdso_range(&v0, &v0_end)) _exit(50);
        size_t vlen = (size_t)(v0_end - v0);
        void *dst = mmap(NULL, vlen, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (dst == MAP_FAILED) _exit(51);
        void *moved = mremap((void *)v0, vlen, vlen, MREMAP_MAYMOVE | MREMAP_FIXED, dst);
        if (moved != dst) _exit(52);
        vdso_cg_fn mcg = NULL; vdso_gtod_fn mgtod = NULL; vdso_res_fn mres = NULL;
        resolve_guest_vdso((uintptr_t)moved, &mcg, &mgtod, &mres);
        if (!mcg || !mgtod || !mres) _exit(53);
        if (*(const uint32_t *)((uintptr_t)mcg + 4) != 0xd4000001u) _exit(54);
        struct timespec ts = { -1, -1 }, res = { -1, -1 };
        struct timeval mtv = { -1, -1 };
        if (mcg(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_nsec < 0) _exit(55);
        if (mgtod(&mtv, NULL) != 0 || mtv.tv_usec < 0) _exit(56);
        if (mres(CLOCK_MONOTONIC, &res) != 0 || res.tv_nsec <= 0) _exit(57);
        if (madvise(moved, vlen, MADV_DONTNEED) != 0) _exit(58);
        if (memcmp(moved, "\x7f""ELF", 4) != 0) _exit(59);
        if (mcg(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_nsec < 0) _exit(60);
        _exit(0);
    }
    int mst = 0;
    if (waitpid(mpid, &mst, 0) != mpid || !WIFEXITED(mst) || WEXITSTATUS(mst) != 0) {
        fprintf(stderr, "mremap vdso child failed: status=0x%x\n", mst);
        return 27;
    }
    printf("OK_MREMAP_VDSO\n");

    /* 8. Multi-threaded vDSO clock calls. */
    pthread_t th[3];
    for (int i = 0; i < 3; i++) {
        if (pthread_create(&th[i], NULL, mt_worker, (void *)(intptr_t)i) != 0) return 28;
    }
    for (int i = 0; i < 3; i++) {
        void *ret = NULL;
        if (pthread_join(th[i], &ret) != 0 || ret != NULL) {
            fprintf(stderr, "mt_worker[%d] failed with ret=%ld\n", i, (long)(intptr_t)ret);
            return 29;
        }
    }
    printf("OK_MT_VDSO\n");
    return 0;
}
"#;
    let Some((_cleanup, helper_path, store_dir)) =
        build_tier3_musl_rootfs("tier3_vdso_fast", "t6a_guest", src)
    else {
        return;
    };

    type VdsoCase<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str);
    let cases: &[VdsoCase<'_>] = &[
        (
            "zygote_fast",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_FAST_SVC", "1"),
            ],
            "patched",
        ),
        (
            "direct_fast",
            &[
                ("APPINE_NATIVE_ZYGOTE", "0"),
                ("APPINE_NATIVE_FAST_SVC", "1"),
            ],
            "patched",
        ),
        (
            "zygote_nofast",
            &[
                ("APPINE_NATIVE_ZYGOTE", "1"),
                ("APPINE_NATIVE_FAST_SVC", "0"),
            ],
            "plain",
        ),
    ];

    for (label, extra_env, arg) in cases {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_appine-run"));
        cmd.args([
            "--tier",
            "3",
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--native-guest",
            helper_path.to_str().unwrap(),
        ]);
        for (k, v) in *extra_env {
            cmd.args(["--env", &format!("{k}={v}")]);
        }
        cmd.args(["--", "/t6a_guest", arg])
            .env("APPINE_NATIVE_EXEC", "1");
        let out = cmd.output().expect("run tier3_vdso_fast");
        let out_s = stdout(&out);
        let err_s = stderr(&out);
        assert!(
            out.status.success()
                && out_s.contains("OK_INSNS")
                && out_s.contains("OK_CLOCKS_AND_HOSTILE")
                && out_s.contains("OK_SIGALRM")
                && out_s.contains("OK_TIMENS")
                && out_s.contains("OK_SECCOMP_RET_PC")
                && out_s.contains("OK_MREMAP_VDSO")
                && out_s.contains("OK_MT_VDSO"),
            "vdso fast case '{label}' failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
            out.status
        );
        eprintln!(
            "[T6 {label}] {} {}",
            out_s
                .lines()
                .find(|l| l.starts_with("VDSO_100K_NS="))
                .unwrap_or(""),
            out_s
                .lines()
                .find(|l| l.starts_with("VDSO_MT_100K_NS="))
                .unwrap_or("")
        );
    }
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn tier3_lazy_gprs_signal_restart_and_fast_fork() {
    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static volatile int g_sig_ok = 0;
static volatile uint64_t g_seen_x19 = 0;
static volatile uint64_t g_seen_x20 = 0;
static volatile uint64_t g_seen_x6 = 0;
static volatile uint64_t g_seen_x7 = 0;

static void sigusr1_sa(int sig, siginfo_t *si, void *ucp) {
    (void)sig; (void)si;
    ucontext_t *uc = (ucontext_t *)ucp;
    g_seen_x6 = uc->uc_mcontext.regs[6];
    g_seen_x7 = uc->uc_mcontext.regs[7];
    g_seen_x19 = uc->uc_mcontext.regs[19];
    g_seen_x20 = uc->uc_mcontext.regs[20];
    g_sig_ok++;
}

static int g_pipe_wr = -1;
static pid_t g_main_tid = 0;
static void *kick_writer(void *arg) {
    (void)arg;
    usleep(5000);
    syscall(SYS_tgkill, getpid(), g_main_tid, SIGUSR1);
    usleep(5000);
    char b = 'Z';
    if (write(g_pipe_wr, &b, 1) != 1) return (void *)1;
    return NULL;
}

static __attribute__((noinline)) long read_with_sentinel_gprs(int fd, char *buf, size_t n,
                                                              uint64_t *out_regs) {
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)n;
    register long x6 __asm__("x6") = 0x6060606060606060LL;
    register long x7 __asm__("x7") = 0x7070707070707070LL;
    register long x8 __asm__("x8") = SYS_read;
    register long x19 __asm__("x19") = 0x1919191919191919LL;
    register long x20 __asm__("x20") = 0x2020202020202020LL;
    __asm__ volatile(
        "svc #0\n"
        : "+r"(x0), "+r"(x6), "+r"(x7), "+r"(x19), "+r"(x20)
        : "r"(x1), "r"(x2), "r"(x8)
        : "memory"
    );
    out_regs[0] = (uint64_t)x6;
    out_regs[1] = (uint64_t)x7;
    out_regs[2] = (uint64_t)x19;
    out_regs[3] = (uint64_t)x20;
    return x0;
}

static volatile int g_child_sig = 0;
static void child_usr2(int sig) { (void)sig; g_child_sig = 1; }

int main(void) {
    /* 1. Stateless inline_out hostile unwritable buffer tests -> -EFAULT. */
    void *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro == MAP_FAILED) return 1;
    errno = 0;
    if (syscall(SYS_fstat, 0, ro) != -1 || errno != EFAULT) { fprintf(stderr, "fstat errno=%d\n", errno); return 2; }
    errno = 0;
    if (syscall(SYS_newfstatat, AT_FDCWD, "/", ro, 0) != -1 || errno != EFAULT) { fprintf(stderr, "newfstatat errno=%d\n", errno); return 3; }
    errno = 0;
    if (syscall(SYS_statx, AT_FDCWD, "/", 0, 0x7ff, ro) != -1 || errno != EFAULT) { fprintf(stderr, "statx errno=%d\n", errno); return 4; }
    errno = 0;
    if (syscall(SYS_getcwd, ro, 4096) != -1 || errno != EFAULT) { fprintf(stderr, "getcwd errno=%d\n", errno); return 5; }
    errno = 0;
    if (syscall(SYS_statfs, "/", ro) != -1 || errno != EFAULT) { fprintf(stderr, "statfs errno=%d\n", errno); return 6; }
    errno = 0;
    if (syscall(SYS_fstatfs, 0, ro) != -1 || errno != EFAULT) { fprintf(stderr, "fstatfs errno=%d\n", errno); return 7; }
    munmap(ro, 4096);
    printf("OK_STATELESS_EFAULT\n");

    /* 2. Zero-handshake plain fork() burst (20x) verifying IDs + immediate parent signal. */
    pid_t my_pid = getpid();
    uid_t my_uid = getuid();
    for (int i = 0; i < 20; i++) {
        pid_t c = fork();
        if (c < 0) return 10;
        if (c == 0) {
            if (getpid() == my_pid) _exit(11);
            if (getppid() != my_pid) _exit(12);
            if ((pid_t)syscall(SYS_gettid) != getpid()) _exit(13);
            if (getuid() != my_uid) _exit(14);
            _exit(0);
        }
        int st = 0;
        if (waitpid(c, &st, 0) != c || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 15;
    }

    /* Immediate signal sent right after zero-handshake fork() must never be dropped. */
    signal(SIGUSR2, child_usr2);
    pid_t sc = fork();
    if (sc < 0) return 16;
    if (sc == 0) {
        for (int spin = 0; spin < 500000 && !g_child_sig; spin++) {
            usleep(100);
        }
        _exit(g_child_sig ? 0 : 17);
    }
    if (kill(sc, SIGUSR2) != 0) return 18;
    int sst = 0;
    if (waitpid(sc, &sst, 0) != sc || !WIFEXITED(sst) || WEXITSTATUS(sst) != 0) return 19;
    printf("OK_FAST_FORK\n");

    /* 3. Lazy GPR (REGS_VALID_NONE) + SA_RESTART signal delivery during blocking Fast-SVC read:
     *    verifies ucontext.regs[6,7,19,20] inside handler AND restored GPRs after restart. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigusr1_sa;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) return 20;

    int pfd[2];
    if (pipe(pfd) != 0) return 21;
    g_pipe_wr = pfd[1];
    g_main_tid = (pid_t)syscall(SYS_gettid);
    pthread_t th;
    if (pthread_create(&th, NULL, kick_writer, NULL) != 0) return 22;

    char ch = 0;
    uint64_t after[4] = { 0 };
    long rn = read_with_sentinel_gprs(pfd[0], &ch, 1, after);
    void *tret = NULL;
    pthread_join(th, &tret);
    close(pfd[0]);
    close(pfd[1]);
    if (rn != 1 || ch != 'Z' || tret != NULL) {
        fprintf(stderr, "read restart failed: rn=%ld ch=%d\n", rn, (int)ch);
        return 23;
    }
    if (g_sig_ok == 0 ||
        g_seen_x6 != 0x6060606060606060ULL ||
        g_seen_x7 != 0x7070707070707070ULL ||
        g_seen_x19 != 0x1919191919191919ULL ||
        g_seen_x20 != 0x2020202020202020ULL) {
        fprintf(stderr, "sigframe lazy GPR mismatch: ok=%d x6=%lx x7=%lx x19=%lx x20=%lx\n",
                g_sig_ok, (unsigned long)g_seen_x6, (unsigned long)g_seen_x7,
                (unsigned long)g_seen_x19, (unsigned long)g_seen_x20);
        return 24;
    }
    if (after[0] != 0x6060606060606060ULL ||
        after[1] != 0x7070707070707070ULL ||
        after[2] != 0x1919191919191919ULL ||
        after[3] != 0x2020202020202020ULL) {
        fprintf(stderr, "post-restart GPR mismatch\n");
        return 25;
    }
    printf("OK_LAZY_GPRS_SIG_RESTART\n");

    /* 4. fork() from multi-threaded process (g_ever_multithreaded == 1) exercises MT reinit. */
    pid_t mc = fork();
    if (mc < 0) return 26;
    if (mc == 0) {
        if (getppid() != my_pid) _exit(27);
        if ((pid_t)syscall(SYS_gettid) != getpid()) _exit(28);
        _exit(0);
    }
    int mst = 0;
    if (waitpid(mc, &mst, 0) != mc || !WIFEXITED(mst) || WEXITSTATUS(mst) != 0) return 29;
    printf("OK_MT_FORK\n");
    return 0;
}
"#;
    let Some((_cleanup, helper_path, store_dir)) =
        build_tier3_musl_rootfs("tier3_t78", "t78_guest", src)
    else {
        return;
    };

    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args([
            "--tier",
            "3",
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--native-guest",
            helper_path.to_str().unwrap(),
            "--",
            "/t78_guest",
        ])
        .env("APPINE_NATIVE_EXEC", "1")
        .output()
        .expect("run tier3_t78");
    let out_s = stdout(&out);
    let err_s = stderr(&out);
    assert!(
        out.status.success()
            && out_s.contains("OK_STATELESS_EFAULT")
            && out_s.contains("OK_FAST_FORK")
            && out_s.contains("OK_LAZY_GPRS_SIG_RESTART")
            && out_s.contains("OK_MT_FORK"),
        "tier3_t78 failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
        out.status
    );
}

#[test]
fn tier3_t9_zygote_seccomp_pipelined_boot_and_fd_hygiene() {
    let Some(cc) = find_c_compiler() else {
        eprintln!("skipping tier3_t9_zygote_seccomp_pipelined_boot_and_fd_hygiene: no C compiler");
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_t9.so");
    let (_, guest_src_base) = output("tier3_t9_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_t9_bin");
    let (_, store_dir) = output("tier3_t9_store");
    let (_, empty_dir) = output("tier3_t9_empty");
    let (_, tar_base) = output("tier3_t9_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        store_dir.clone(),
        empty_dir.clone(),
        tar_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>

#define SYS_read          63
#define SYS_write         64
#define SYS_exit_group    94
#define SYS_clock_gettime 113
#define SYS_getpid        172
#define SYS_getuid        174
#define SYS_getgid        176
#define SYS_munmap        215
#define SYS_clone         220
#define SYS_execve        221
#define SYS_mmap          222
#define SYS_wait4         260

#define PROT_READ         1
#define PROT_WRITE        2
#define PROT_EXEC         4
#define MAP_PRIVATE       0x02
#define MAP_ANONYMOUS     0x20
#define SIGCHLD           17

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
                     : "memory", "cc");
    return x0;
}

static void write_str(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sc6(SYS_write, 1, (long)s, n, 0, 0, 0);
}

__attribute__((noreturn)) static void die(const char *msg, int code) {
    write_str(msg);
    sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static int streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static void flush_icache(void *addr, unsigned long len) {
    uint64_t ctr = 0;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uint64_t dline = 4ULL << ((ctr >> 16) & 0xf);
    uint64_t iline = 4ULL << (ctr & 0xf);
    uint64_t start = (uint64_t)(uintptr_t)addr;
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

/* Executes a raw unpatched `svc #0` from a freshly mmapped RWX page (< 256 GiB) so Fast-SVC
 * cannot rewrite it; only an actively enforced seccomp-bpf filter intercepts it and returns the
 * virtual guest PID rather than the host helper PID. */
static void verify_seccomp_rwx_svc(long expected_pid) {
    long page = sc6(SYS_mmap, 0, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page < 0 || (uint64_t)page >= 0x4000000000ULL) {
        die("FAIL_RWX_MMAP\n", 10);
    }
    uint32_t *code = (uint32_t *)(uintptr_t)page;
    code[0] = 0xd2801588u; /* movz x8, #172 (SYS_getpid) */
    code[1] = 0xd4000001u; /* svc #0 */
    code[2] = 0xd65f03c0u; /* ret */
    flush_icache(code, 12);
    long (*fn)(void) = (long (*)(void))(uintptr_t)page;
    long got = fn();
    sc6(SYS_munmap, page, 4096, 0, 0, 0, 0);
    if (got != expected_pid) {
        die("FAIL_SECCOMP_RWX_PID\n", 11);
    }
}

static long spawn_worker(const char *self, char *const envp[]) {
    long pid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid < 0) die("FAIL_FORK\n", 20);
    if (pid == 0) {
        char *argv_w[3] = { (char *)self, (char *)"worker", (char *)0 };
        sc6(SYS_execve, (long)self, (long)argv_w, (long)envp, 0, 0, 0);
        sc6(SYS_exit_group, 127, 0, 0, 0, 0, 0);
    }
    return pid;
}

static void wait_ok(long pid, const char *tag) {
    int st = 0;
    long w = sc6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0);
    if (w != pid || (st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0) {
        write_str(tag);
        sc6(SYS_exit_group, 30, 0, 0, 0, 0, 0);
    }
}

static char g_big_env[65536];

void _start_c(uint64_t *sp) {
    /* First syscalls verify pre-populated SHM ID cache works immediately on pipelined boot. */
    long pid = sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
    long uid = sc6(SYS_getuid, 0, 0, 0, 0, 0, 0);
    long gid = sc6(SYS_getgid, 0, 0, 0, 0, 0, 0);
    if (pid <= 0 || uid < 0 || gid < 0) die("FAIL_INIT_IDS\n", 1);

    uint64_t argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *self = (argc > 0 && argv[0]) ? argv[0] : "/t9_guest";
    const char *mode = (argc > 1 && argv[1]) ? argv[1] : "suite";

    verify_seccomp_rwx_svc(pid);

    if (streq(mode, "hold")) {
        write_str("READY\n");
        char b = 0;
        sc6(SYS_read, 0, (long)&b, 1, 0, 0, 0);
        sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "worker")) {
        uint64_t ts[2] = { 0, 0 };
        if (sc6(SYS_clock_gettime, 1, (long)ts, 0, 0, 0, 0) != 0) {
            die("FAIL_WORKER_CLOCK\n", 12);
        }
        sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }

    /* 1. Parallel burst of 4 pipelined execve workers sharing ZYGOTE_PREMAP_CACHE. */
    char *env_fast[2] = { (char *)"APPINE_NATIVE_EXEC=1", (char *)0 };
    long pids[4];
    for (int i = 0; i < 4; i++) {
        pids[i] = spawn_worker(self, env_fast);
    }
    for (int i = 0; i < 4; i++) {
        wait_ok(pids[i], "FAIL_PARALLEL_WORKER\n");
    }
    write_str("OK_PARALLEL_PIPELINE\n");

    /* 2. Pipelined large-stack (> 48 KiB) execve worker (vm_write fallback). */
    g_big_env[0] = 'B'; g_big_env[1] = 'I'; g_big_env[2] = 'G'; g_big_env[3] = '=';
    for (int i = 4; i < (int)sizeof(g_big_env) - 1; i++) g_big_env[i] = 'X';
    g_big_env[sizeof(g_big_env) - 1] = '\0';
    char *env_big[3] = { (char *)"APPINE_NATIVE_EXEC=1", g_big_env, (char *)0 };
    wait_ok(spawn_worker(self, env_big), "FAIL_LARGE_STACK_WORKER\n");
    write_str("OK_LARGE_STACK_PIPELINE\n");

    /* 3. Pipelined APPINE_NATIVE_FAST_SVC=0 worker (unpatched [vdso] override). */
    char *env_nofast[3] = {
        (char *)"APPINE_NATIVE_EXEC=1",
        (char *)"APPINE_NATIVE_FAST_SVC=0",
        (char *)0,
    };
    wait_ok(spawn_worker(self, env_nofast), "FAIL_NOFAST_WORKER\n");
    write_str("OK_NOFAST_OVERRIDE\n");

    sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  b _start_c\n"
);
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    let cc_status = Command::new(&cc)
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-fno-stack-protector",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(&guest_bin_path)
        .arg(&guest_src_path)
        .status()
        .expect("compile t9 guest");
    assert!(cc_status.success(), "t9 guest compile failed");

    std::fs::create_dir_all(&empty_dir).unwrap();
    std::fs::copy(&guest_bin_path, empty_dir.join("t9_guest")).unwrap();
    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&tar_path)
        .arg("-C")
        .arg(&empty_dir)
        .arg(".")
        .status()
        .expect("tar");
    assert!(tar_status.success());

    let import = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args(["--rootfs", store_dir.to_str().unwrap(), "--import"])
        .arg(&tar_path)
        .output()
        .expect("import store");
    assert!(import.status.success(), "import: {}", stderr(&import));

    // A. Inspect live host `/proc/<pid>/{status,fd}` for both `--zygote` and its forked child:
    //    verifies T9-1 (seccomp-bpf pre-installed once in `--zygote`, `Seccomp_filters: 1` on
    //    both Zygote and child) and T9-3 (no leaked fds >= 5 in Zygote children).
    {
        use std::io::Read as _;
        use std::process::Stdio;
        let mut child = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args([
                "--tier",
                "3",
                "--rootfs",
                store_dir.to_str().unwrap(),
                "--native-guest",
                helper_path.to_str().unwrap(),
                "--",
                "/t9_guest",
                "hold",
            ])
            .env("APPINE_NATIVE_EXEC", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hold guest");
        let appine_pid = child.id() as i32;
        let mut stdout_pipe = child.stdout.take().unwrap();
        let mut ready = [0u8; 6];
        stdout_pipe
            .read_exact(&mut ready)
            .expect("read READY from hold guest");
        assert_eq!(&ready, b"READY\n");

        let read_status_field = |pid: i32, key: &str| -> Option<String> {
            let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
            text.lines()
                .find_map(|line| line.strip_prefix(key).map(|rest| rest.trim().to_string()))
        };

        let helper_name = helper_path.file_name().unwrap().to_str().unwrap();
        let mut zygote_pid = None;
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            if read_status_field(pid, "PPid:").as_deref() != Some(&appine_pid.to_string()) {
                continue;
            }
            let Ok(cmd) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
                continue;
            };
            let cmd_s = String::from_utf8_lossy(&cmd);
            if cmd_s.contains(helper_name) && cmd_s.contains("--zygote") {
                zygote_pid = Some(pid);
                break;
            }
        }
        let zpid = zygote_pid.expect("expected live --zygote helper under appine-run");
        let appine_filters =
            read_status_field(appine_pid, "Seccomp_filters:").and_then(|s| s.parse::<u32>().ok());
        assert_eq!(
            read_status_field(zpid, "Seccomp:").as_deref(),
            Some("2"),
            "--zygote must pre-install seccomp filter mode"
        );
        assert_eq!(
            read_status_field(zpid, "NoNewPrivs:").as_deref(),
            Some("1"),
            "--zygote must set NoNewPrivs once"
        );
        let z_filters =
            read_status_field(zpid, "Seccomp_filters:").and_then(|s| s.parse::<u32>().ok());
        if let (Some(af), Some(zf)) = (appine_filters, z_filters) {
            assert_eq!(
                zf,
                af + 1,
                "--zygote must stack exactly 1 seccomp filter above appine-run"
            );
        }

        let mut helper_child_pid = None;
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            if read_status_field(pid, "PPid:").as_deref() == Some(&zpid.to_string()) {
                helper_child_pid = Some(pid);
                break;
            }
        }
        let hpid = helper_child_pid.expect("expected live Zygote-spawned helper child");
        assert_eq!(
            read_status_field(hpid, "Seccomp:").as_deref(),
            Some("2"),
            "Zygote child must inherit seccomp filter mode"
        );
        assert_eq!(
            read_status_field(hpid, "NoNewPrivs:").as_deref(),
            Some("1"),
            "Zygote child must inherit NoNewPrivs"
        );
        if let (Some(zf), Some(hf)) = (
            z_filters,
            read_status_field(hpid, "Seccomp_filters:").and_then(|s| s.parse::<u32>().ok()),
        ) {
            assert_eq!(
                hf, zf,
                "Zygote child must inherit --zygote's seccomp filter without stacking another"
            );
        }

        let mut open_fds: Vec<u32> = std::fs::read_dir(format!("/proc/{hpid}/fd"))
            .expect("read helper /proc/pid/fd")
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
            .collect();
        open_fds.sort_unstable();
        assert!(
            open_fds.iter().all(|&fd| fd <= 4),
            "Zygote child leaked unexpected host fds >= 5: {open_fds:?}"
        );

        drop(child.stdin.take());
        let out = child.wait_with_output().expect("wait hold guest");
        assert!(
            out.status.success(),
            "hold guest failed: status={:?}\nstderr:\n{}",
            out.status,
            stderr(&out)
        );
    }

    // B. Run the full suite under both prewarmed pipelined `--zygote` and direct-spawn fallback.
    for (label, zygote_val) in [("zygote_pipelined", "1"), ("direct_fallback", "0")] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args([
                "--tier",
                "3",
                "--rootfs",
                store_dir.to_str().unwrap(),
                "--native-guest",
                helper_path.to_str().unwrap(),
                "--",
                "/t9_guest",
                "suite",
            ])
            .env("APPINE_NATIVE_EXEC", "1")
            .env("APPINE_NATIVE_ZYGOTE", zygote_val)
            .output()
            .expect("run t9 suite");
        let out_s = stdout(&out);
        let err_s = stderr(&out);
        assert!(
            out.status.success()
                && out_s.contains("OK_PARALLEL_PIPELINE")
                && out_s.contains("OK_LARGE_STACK_PIPELINE")
                && out_s.contains("OK_NOFAST_OVERRIDE"),
            "tier3_t9 ({label}) failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
            out.status
        );
    }
}

#[test]
fn tier3_t10_mt_inline_out_fast_syscalls_and_ro_regs_delta() {
    let Some(cc) = find_c_compiler() else {
        eprintln!(
            "skipping tier3_t10_mt_inline_out_fast_syscalls_and_ro_regs_delta: no C compiler"
        );
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_t10.so");
    let (_, guest_src_base) = output("tier3_t10_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_t10_bin");
    let (_, rootfs_dir) = output("tier3_t10_rootfs");
    let (_, tar_base) = output("tier3_t10_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let (_, store_dir) = output("tier3_t10_store");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        rootfs_dir.clone(),
        tar_path.clone(),
        store_dir.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>
#include <stddef.h>

#define SYS_openat      56
#define SYS_close       57
#define SYS_pipe2       59
#define SYS_getdents64  61
#define SYS_lseek       62
#define SYS_read        63
#define SYS_write       64
#define SYS_writev      66
#define SYS_pread64     67
#define SYS_ppoll       73
#define SYS_fstat       80
#define SYS_exit        93
#define SYS_exit_group  94
#define SYS_futex       98
#define SYS_socket      198
#define SYS_getpeername 205
#define SYS_recvfrom    207
#define SYS_munmap      215
#define SYS_clone       220
#define SYS_mmap        222
#define SYS_mprotect    226
#define SYS_dup3        24

#define AT_FDCWD        (-100)
#define O_RDONLY        0
#define O_RDWR          2
#define O_DIRECTORY     040000 /* AArch64 O_DIRECTORY (0x4000) */
#define O_NONBLOCK      04000
#define SEEK_CUR        1
#define SEEK_SET        0
#define PROT_NONE       0
#define PROT_READ       1
#define PROT_WRITE      2
#define MAP_SHARED      0x01
#define MAP_PRIVATE     0x02
#define MAP_ANONYMOUS   0x20
#define MAP_FIXED       0x10
#define EFAULT          14
#define EAGAIN          11
#define ENOTCONN        107
#define AF_INET         2
#define SOCK_STREAM     1
#define SOCK_NONBLOCK   04000
#define MSG_DONTWAIT    0x40
#define POLLIN          0x001
#define CLONE_VM        0x00000100
#define CLONE_FS        0x00000200
#define CLONE_FILES     0x00000400
#define CLONE_SIGHAND   0x00000800
#define CLONE_THREAD    0x00010000
#define CLONE_CHILD_CLEARTID 0x00200000
#define FUTEX_WAIT      0

struct k_iovec { void *base; size_t len; };
struct k_pollfd { int32_t fd; int16_t events; int16_t revents; };
struct k_timespec { int64_t sec; int64_t nsec; };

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static void write_str(const char *s) { sc6(SYS_write, 1, (long)s, (long)slen(s), 0, 0, 0); }
static void die(const char *msg, int code) {
    write_str(msg);
    sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

static uint64_t g_page_size = 4096;

static void check_file_and_dir_ops(int is_mt) {
    /* Allocate a 3-page window: [RW | RO | RW] to test single-page, cross-page, and EFAULT. */
    long raw = sc6(SYS_mmap, 0, (long)(3 * g_page_size), PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw < 0) die("FAIL_MMAP\n", 10);
    uint8_t *base = (uint8_t *)(uintptr_t)raw;
    if (sc6(SYS_mprotect, (long)(base + g_page_size), (long)g_page_size, PROT_READ, 0, 0, 0) != 0) {
        die("FAIL_MPROTECT_RO\n", 11);
    }

    int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/data/sample.txt", O_RDONLY, 0, 0, 0);
    if (fd < 0) die("FAIL_OPEN_SAMPLE\n", 12);

    /* fstat + dup3 + close exercises O(1) incremental Fast::ro_regs delta. */
    uint8_t st[128];
    if (sc6(SYS_fstat, fd, (long)st, 0, 0, 0, 0) != 0) die("FAIL_FSTAT_1\n", 13);
    int fd2 = (int)sc6(SYS_dup3, fd, fd + 5, 0, 0, 0, 0);
    if (fd2 != fd + 5) die("FAIL_DUP3\n", 14);
    if (sc6(SYS_fstat, fd2, (long)st, 0, 0, 0, 0) != 0) die("FAIL_FSTAT_2\n", 15);
    if (sc6(SYS_close, fd2, 0, 0, 0, 0, 0) != 0) die("FAIL_CLOSE_2\n", 16);

    /* 1. Large-buffer read (count=8192 > 4096) on 1500-byte file hits inline_out in ST and MT! */
    static uint8_t big_buf[8192];
    long r = sc6(SYS_read, fd, (long)big_buf, 8192, 0, 0, 0);
    if (r != 1500 || big_buf[0] != 'A' || big_buf[1499] != 'Z') {
        die(is_mt ? "FAIL_MT_READ_BIG\n" : "FAIL_ST_READ_BIG\n", 17);
    }

    /* 2. Hostile read into PROT_READ page must return -EFAULT AND not advance f_pos! */
    if (sc6(SYS_lseek, fd, 100, SEEK_SET, 0, 0, 0) != 100) die("FAIL_LSEEK\n", 18);
    if (sc6(SYS_read, fd, (long)(base + g_page_size), 64, 0, 0, 0) != -EFAULT) {
        die("FAIL_READ_RO_EFAULT\n", 19);
    }
    if (sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0) != 100) {
        die("FAIL_READ_RO_POS_CHANGED\n", 20);
    }

    /* 3. Partial-page read across [RW | RO] boundary must copy exact page-1 bytes (64 B). */
    uint8_t *split = base + g_page_size - 64;
    long pr = sc6(SYS_read, fd, (long)split, 200, 0, 0, 0);
    if (pr != 64 || sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0) != 164) {
        die("FAIL_READ_PARTIAL_SPLIT\n", 21);
    }

    /* 4. Single-page and cross-page pread64 + hostile PROT_READ / partial split. */
    uint8_t pbuf[256];
    long p1 = sc6(SYS_pread64, fd, (long)pbuf, 128, 0, 0, 0);
    if (p1 != 128 || pbuf[0] != 'A') die("FAIL_PREAD_SINGLE\n", 22);
    if (sc6(SYS_pread64, fd, (long)(base + g_page_size), 64, 0, 0, 0) != -EFAULT) {
        die("FAIL_PREAD_RO_EFAULT\n", 23);
    }
    long p2 = sc6(SYS_pread64, fd, (long)split, 200, 0, 0, 0);
    if (p2 != 64 || split[0] != 'A') die("FAIL_PREAD_PARTIAL_SPLIT\n", 24);
    /* Verify f_pos stayed untouched by pread64. */
    if (sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0) != 164) die("FAIL_PREAD_POS\n", 25);

    /* 5. getdents64 with 8 KiB buffer + hostile PROT_READ (must not advance dir pos). */
    int dfd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/data", O_RDONLY | O_DIRECTORY, 0, 0, 0);
    if (dfd < 0) die("FAIL_OPEN_DIR\n", 26);
    if (sc6(SYS_getdents64, dfd, (long)(base + g_page_size), 256, 0, 0, 0) != -EFAULT) {
        die("FAIL_GETDENTS_RO\n", 27);
    }
    long gd = sc6(SYS_getdents64, dfd, (long)big_buf, 8192, 0, 0, 0);
    if (gd <= 0) die("FAIL_GETDENTS_OK\n", 28);
    sc6(SYS_close, dfd, 0, 0, 0, 0, 0);

    /* 6. Pipe read into PROT_READ must return -EFAULT WITHOUT consuming pipe bytes! */
    int pfd[2] = { -1, -1 };
    if (sc6(SYS_pipe2, (long)pfd, 0, 0, 0, 0, 0) != 0) die("FAIL_PIPE2\n", 29);
    const char *tok = "KEEP-ME!";
    if (sc6(SYS_write, pfd[1], (long)tok, 8, 0, 0, 0) != 8) die("FAIL_PIPE_WR\n", 30);
    if (sc6(SYS_read, pfd[0], (long)(base + g_page_size), 8, 0, 0, 0) != -EFAULT) {
        die("FAIL_PIPE_RD_RO\n", 31);
    }
    char got[8] = { 0 };
    if (sc6(SYS_read, pfd[0], (long)got, 8, 0, 0, 0) != 8 || got[0] != 'K' || got[7] != '!') {
        die("FAIL_PIPE_DATA_LOST\n", 32);
    }

    /* 7. ppoll: empty+zero timeout, ready+NULL, ready+Finite, ready+RO timeout (must NOT EFAULT). */
    struct k_pollfd pf = { pfd[0], POLLIN, 0 };
    struct k_timespec zero_ts = { 0, 0 };
    if (sc6(SYS_ppoll, (long)&pf, 1, (long)&zero_ts, 0, 8, 0) != 0 || pf.revents != 0) {
        die("FAIL_PPOLL_ZERO\n", 33);
    }
    if (sc6(SYS_write, pfd[1], (long)"X", 1, 0, 0, 0) != 1) die("FAIL_PIPE_WR2\n", 34);
    pf.revents = 0;
    if (sc6(SYS_ppoll, (long)&pf, 1, 0, 0, 8, 0) != 1 || (pf.revents & POLLIN) == 0) {
        die("FAIL_PPOLL_NULL\n", 35);
    }
    struct k_timespec fin_ts = { 2, 0 };
    pf.revents = 0;
    if (sc6(SYS_ppoll, (long)&pf, 1, (long)&fin_ts, 0, 8, 0) != 1 || (pf.revents & POLLIN) == 0) {
        die("FAIL_PPOLL_FINITE\n", 36);
    }
    /* Read-only timeout on ready pipe: must succeed with 1 (Linux/Appine ignores timeout EFAULT). */
    struct k_timespec *ro_ts = (struct k_timespec *)(base + g_page_size);
    pf.revents = 0;
    if (sc6(SYS_ppoll, (long)&pf, 1, (long)ro_ts, 0, 8, 0) != 1 || (pf.revents & POLLIN) == 0) {
        die("FAIL_PPOLL_RO_TS\n", 37);
    }
    /* writev (2 iovecs) on pipe */
    struct k_iovec iovs[2] = { { (void *)"AB", 2 }, { (void *)"CD", 2 } };
    if (sc6(SYS_writev, pfd[1], (long)iovs, 2, 0, 0, 0) != 4) die("FAIL_WRITEV\n", 38);
    char pbuf5[5] = { 0 };
    if (sc6(SYS_read, pfd[0], (long)pbuf5, 5, 0, 0, 0) != 5 || pbuf5[4] != 'D') {
        die("FAIL_WRITEV_RD\n", 39);
    }
    sc6(SYS_close, pfd[0], 0, 0, 0, 0, 0);
    sc6(SYS_close, pfd[1], 0, 0, 0, 0, 0);

    /* 8. getpeername (-ENOTCONN) on unconnected TCP socket. */
    int sfd = (int)sc6(SYS_socket, AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0, 0, 0, 0);
    if (sfd < 0) die("FAIL_SOCKET\n", 40);
    uint8_t sa[32];
    uint32_t salen = sizeof(sa);
    if (sc6(SYS_getpeername, sfd, (long)sa, (long)&salen, 0, 0, 0) != -ENOTCONN) {
        die("FAIL_GETPEERNAME\n", 41);
    }
    sc6(SYS_close, sfd, 0, 0, 0, 0, 0);

    /* 9. If MT, also exercise MAP_SHARED (flips g_shared_va_ever=1 -> g_mem_lock probe path). */
    if (is_mt) {
        long sh = sc6(SYS_mmap, 0, (long)g_page_size, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (sh < 0) die("FAIL_MMAP_SHARED\n", 42);
        uint8_t *shbuf = (uint8_t *)(uintptr_t)sh;
        if (sc6(SYS_lseek, fd, 0, SEEK_SET, 0, 0, 0) != 0) die("FAIL_LSEEK_SH\n", 43);
        if (sc6(SYS_read, fd, (long)shbuf, 128, 0, 0, 0) != 128 || shbuf[0] != 'A') {
            die("FAIL_READ_SHARED\n", 44);
        }
        if (sc6(SYS_read, fd, (long)pbuf, 128, 0, 0, 0) != 128) {
            die("FAIL_READ_AFTER_SHARED\n", 45);
        }
        sc6(SYS_munmap, sh, (long)g_page_size, 0, 0, 0, 0);
    }

    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    sc6(SYS_munmap, raw, (long)(3 * g_page_size), 0, 0, 0, 0);
}

static volatile uint32_t g_child_tid = 1;
static volatile int g_worker_ok = 0;

static void worker_fn(void) {
    uint8_t buf[256];
    for (int i = 0; i < 32; i++) {
        int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/data/sample.txt", O_RDONLY, 0, 0, 0);
        if (fd < 0) sc6(SYS_exit, 1, 0, 0, 0, 0, 0);
        uint8_t st[128];
        if (sc6(SYS_fstat, fd, (long)st, 0, 0, 0, 0) != 0) sc6(SYS_exit, 2, 0, 0, 0, 0, 0);
        if (sc6(SYS_read, fd, (long)buf, 256, 0, 0, 0) != 256 || buf[0] != 'A') {
            sc6(SYS_exit, 3, 0, 0, 0, 0, 0);
        }
        sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    }
    __atomic_store_n(&g_worker_ok, 1, __ATOMIC_RELEASE);
    sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
}

static long spawn_thread(void *stack_top, void (*fn)(void)) {
    register long x0 __asm__("x0") =
        CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_CHILD_CLEARTID;
    register long x1 __asm__("x1") = (long)stack_top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = (long)&g_child_tid;
    register long x8 __asm__("x8") = SYS_clone;
    register long x9 __asm__("x9") = (long)fn;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "blr x9\n"
        "mov x8, #93\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8), "r"(x9)
        : "memory", "x10", "x11", "x12", "x13", "x14", "x15", "x30");
    return x0;
}

void _start_c(uint64_t *sp) {
    uint64_t argc = sp[0];
    uint64_t *p = sp + 1 + argc + 1;
    while (*p != 0) p++;
    p++;
    for (; p[0] != 0; p += 2) {
        if (p[0] == 6 /* AT_PAGESZ */) g_page_size = p[1];
    }

    /* Phase 1: Single-threaded checks. */
    check_file_and_dir_ops(0);
    write_str("OK_ST_T10\n");

    /* Phase 2: Transition to multi-threaded (g_ever_multithreaded = 1) and run concurrent ops. */
    long stk = sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stk < 0) die("FAIL_STACK\n", 50);
    long tid = spawn_thread((void *)(uintptr_t)(stk + 65536), worker_fn);
    if (tid <= 0) die("FAIL_CLONE\n", 51);
    while (__atomic_load_n(&g_child_tid, __ATOMIC_ACQUIRE) != 0) {
        sc6(SYS_futex, (long)&g_child_tid, FUTEX_WAIT, (long)g_child_tid, 0, 0, 0);
    }
    if (__atomic_load_n(&g_worker_ok, __ATOMIC_ACQUIRE) != 1) die("FAIL_WORKER\n", 52);

    check_file_and_dir_ops(1);
    write_str("OK_MT_T10\n");
    sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  b _start_c\n"
);
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    let cc_status = Command::new(&cc)
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-fno-stack-protector",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(&guest_bin_path)
        .arg(&guest_src_path)
        .status()
        .expect("compile t10 guest");
    assert!(cc_status.success(), "t10 guest compile failed");

    std::fs::create_dir_all(rootfs_dir.join("data")).unwrap();
    std::fs::copy(&guest_bin_path, rootfs_dir.join("t10_guest")).unwrap();
    let mut sample = vec![b'B'; 1500];
    sample[0] = b'A';
    sample[1499] = b'Z';
    std::fs::write(rootfs_dir.join("data/sample.txt"), &sample).unwrap();
    std::fs::write(rootfs_dir.join("data/extra.txt"), b"hello").unwrap();

    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&tar_path)
        .arg("-C")
        .arg(&rootfs_dir)
        .arg(".")
        .status()
        .expect("tar");
    assert!(tar_status.success());

    let import = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args(["--rootfs", store_dir.to_str().unwrap(), "--import"])
        .arg(&tar_path)
        .output()
        .expect("import store");
    assert!(import.status.success(), "import: {}", stderr(&import));

    for (label, zygote_val) in [("zygote", "1"), ("direct", "0")] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args([
                "--tier",
                "3",
                "--rootfs",
                store_dir.to_str().unwrap(),
                "--native-guest",
                helper_path.to_str().unwrap(),
                "--",
                "/t10_guest",
            ])
            .env("APPINE_NATIVE_EXEC", "1")
            .env("APPINE_NATIVE_ZYGOTE", zygote_val)
            .output()
            .expect("run t10 guest");
        let out_s = stdout(&out);
        let err_s = stderr(&out);
        assert!(
            out.status.success() && out_s.contains("OK_ST_T10") && out_s.contains("OK_MT_T10"),
            "tier3_t10 ({label}) failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
            out.status
        );
    }
}

#[test]
fn tier3_route_a_inline_io_ro_cache_and_fast_reads() {
    let Some(cc) = find_c_compiler() else {
        eprintln!("skipping tier3_route_a_inline_io_ro_cache_and_fast_reads: no C compiler");
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_route_a.so");
    let (_, guest_src_base) = output("tier3_route_a_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_route_a_bin");
    let (_, rootfs_dir) = output("tier3_route_a_rootfs");
    let (_, tar_base) = output("tier3_route_a_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let (_, store_dir) = output("tier3_route_a_store");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        rootfs_dir.clone(),
        tar_path.clone(),
        store_dir.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>
#include <stddef.h>

#define SYS_fcntl               25
#define SYS_inotify_init1       26
#define SYS_inotify_add_watch   27
#define SYS_unlinkat            35
#define SYS_openat              56
#define SYS_close               57
#define SYS_getdents64          61
#define SYS_lseek               62
#define SYS_read                63
#define SYS_write               64
#define SYS_pread64             67
#define SYS_pwrite64            68
#define SYS_exit                93
#define SYS_exit_group          94
#define SYS_futex               98
#define SYS_clone               220
#define SYS_mmap                222
#define SYS_mprotect            226

#define AT_FDCWD      (-100)
#define O_RDONLY      0
#define O_RDWR        2
#define O_CREAT       0100
#define O_TRUNC       01000
#define O_NONBLOCK    04000
#define O_DIRECTORY   040000
#define O_CLOEXEC     02000000
#define F_GETFD       1
#define F_SETFD       2
#define F_GETFL       3
#define F_SETFL       4
#define FD_CLOEXEC    1
#define SEEK_SET      0
#define SEEK_CUR      1
#define IN_ACCESS     0x00000001u
#define IN_NONBLOCK   04000
#define PROT_NONE     0
#define PROT_READ     1
#define PROT_WRITE    2
#define MAP_PRIVATE   0x02
#define MAP_ANONYMOUS 0x20
#define EFAULT        14
#define EINVAL        22
#define CLONE_VM      0x00000100ULL
#define CLONE_FS      0x00000200ULL
#define CLONE_FILES   0x00000400ULL
#define CLONE_SIGHAND 0x00000800ULL
#define CLONE_THREAD  0x00010000ULL
#define FUTEX_WAIT    0
#define FUTEX_WAKE    1

#define BIG_SIZE      (128 * 1024)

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

static void write_str(int fd, const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    sc6(SYS_write, fd, (long)s, (long)n, 0, 0, 0);
}

static void die(const char *msg, int code) {
    write_str(2, msg);
    sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

static inline uint8_t pattern_byte(size_t idx) {
    return (uint8_t)(((idx * 31u) ^ (idx >> 7)) & 0xffu);
}

static void check_pattern(const uint8_t *buf, size_t off, size_t len, const char *msg, int code) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != pattern_byte(off + i)) die(msg, code);
    }
}

extern long spawn_thread(uint64_t flags, void *stack_top, void (*fn)(void *), void *arg);
__asm__(
    ".global spawn_thread\n"
    ".type spawn_thread, %function\n"
    "spawn_thread:\n"
    "  stp x29, x30, [sp, #-32]!\n"
    "  stp x19, x20, [sp, #16]\n"
    "  mov x19, x2\n"
    "  mov x20, x3\n"
    "  mov x8, #220\n"
    "  mov x2, #0\n"
    "  mov x3, #0\n"
    "  mov x4, #0\n"
    "  svc #0\n"
    "  cbnz x0, 1f\n"
    "  mov x0, x20\n"
    "  blr x19\n"
    "  mov x0, #0\n"
    "  mov x8, #93\n"
    "  svc #0\n"
    "1:\n"
    "  ldp x19, x20, [sp, #16]\n"
    "  ldp x29, x30, [sp], #32\n"
    "  ret\n"
);

struct WorkerCtx {
    int shared_fd;
    int id;
    uint32_t done;
    int failed;
};

static uint8_t g_worker_stacks[4][65536] __attribute__((aligned(16)));
static uint8_t g_worker_bufs[4][96 * 1024] __attribute__((aligned(65536)));
static struct WorkerCtx g_workers[4];

static void worker_fn(void *arg) {
    struct WorkerCtx *w = (struct WorkerCtx *)arg;
    uint8_t *buf = g_worker_bufs[w->id];

    /* 1. Parallel single-page stateless pread64 + 24 KiB MT_NONSTREAM pread64 + 96 KiB vm_write pread64. */
    for (int iter = 0; iter < 16; iter++) {
        size_t off1 = (size_t)((w->id * 4096 + iter * 137) % (BIG_SIZE - 4096));
        long r1 = sc6(SYS_pread64, w->shared_fd, (long)buf, 2048, (long)off1, 0, 0);
        if (r1 != 2048) { w->failed = 1; goto out; }
        for (size_t i = 0; i < 2048; i++) {
            if (buf[i] != pattern_byte(off1 + i)) { w->failed = 2; goto out; }
        }

        size_t off2 = (size_t)((w->id * 8192 + iter * 251) % (BIG_SIZE - 24576));
        long r2 = sc6(SYS_pread64, w->shared_fd, (long)buf, 24576, (long)off2, 0, 0);
        if (r2 != 24576) { w->failed = 3; goto out; }
        for (size_t i = 0; i < 24576; i++) {
            if (buf[i] != pattern_byte(off2 + i)) { w->failed = 4; goto out; }
        }

        size_t off3 = (size_t)(w->id * 4096);
        long r3 = sc6(SYS_pread64, w->shared_fd, (long)buf, 96 * 1024, (long)off3, 0, 0);
        if (r3 != 96 * 1024) { w->failed = 5; goto out; }
        for (size_t i = 0; i < 96 * 1024; i++) {
            if (buf[i] != pattern_byte(off3 + i)) { w->failed = 6; goto out; }
        }

        /* BKL-free fcntl(F_GETFL) in parallel. */
        long fl = sc6(SYS_fcntl, w->shared_fd, F_GETFL, 0, 0, 0, 0);
        if ((fl & 3) != O_RDONLY) { w->failed = 7; goto out; }
    }

    /* 2. Per-thread openat(O_RDONLY) -> RoFileCache hit + BKL-free read + lseek interleaving. */
    int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/data/big.bin", O_RDONLY, 0, 0, 0);
    if (fd < 0) { w->failed = 8; goto out; }
    long n1 = sc6(SYS_read, fd, (long)buf, 20000, 0, 0, 0);
    if (n1 != 20000) { w->failed = 9; goto out; }
    for (size_t i = 0; i < 20000; i++) {
        if (buf[i] != pattern_byte(i)) { w->failed = 10; goto out; }
    }
    long cur = sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0);
    if (cur != 20000) { w->failed = 11; goto out; }
    long n2 = sc6(SYS_read, fd, (long)buf, 40000, 0, 0, 0);
    if (n2 != 40000) { w->failed = 12; goto out; }
    for (size_t i = 0; i < 40000; i++) {
        if (buf[i] != pattern_byte(20000 + i)) { w->failed = 13; goto out; }
    }
    if (sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0) != 60000) { w->failed = 14; goto out; }
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);

out:
    __atomic_store_n(&w->done, 1u, __ATOMIC_RELEASE);
    sc6(SYS_futex, (long)&w->done, FUTEX_WAKE, 1, 0, 0, 0);
}

static uint8_t g_buf[BIG_SIZE] __attribute__((aligned(65536)));
static uint8_t g_wbuf[BIG_SIZE] __attribute__((aligned(65536)));

void _start(void) {
    /* Map 128 KiB RW + 64 KiB PROT_NONE guard so page-boundary faults work on 4 KiB & 16 KiB hosts. */
    long map_res = sc6(SYS_mmap, 0, 192 * 1024, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map_res < 0) die("FAIL_MMAP\n", 1);
    uint8_t *guarded = (uint8_t *)map_res;
    if (sc6(SYS_mprotect, (long)(guarded + 128 * 1024), 64 * 1024, PROT_NONE, 0, 0, 0) != 0)
        die("FAIL_MPROT\n", 2);

    /* 1. T12 fcntl(F_GETFD / F_GETFL) fast path & invalidation across F_SETFD / F_SETFL. */
    int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/data/big.bin", O_RDONLY, 0, 0, 0);
    if (fd < 0) die("FAIL_OPEN_BIG\n", 3);
    if (sc6(SYS_fcntl, fd, F_GETFD, 0, 0, 0, 0) != 0) die("FAIL_GETFD0\n", 4);
    if (sc6(SYS_fcntl, fd, F_SETFD, FD_CLOEXEC, 0, 0, 0) != 0) die("FAIL_SETFD\n", 5);
    if (sc6(SYS_fcntl, fd, F_GETFD, 0, 0, 0, 0) != FD_CLOEXEC) die("FAIL_GETFD1\n", 6);
    long fl0 = sc6(SYS_fcntl, fd, F_GETFL, 0, 0, 0, 0);
    if ((fl0 & 3) != O_RDONLY || (fl0 & O_NONBLOCK) != 0) die("FAIL_GETFL0\n", 7);
    if (sc6(SYS_fcntl, fd, F_SETFL, O_NONBLOCK, 0, 0, 0) != 0) die("FAIL_SETFL\n", 8);
    long fl1 = sc6(SYS_fcntl, fd, F_GETFL, 0, 0, 0, 0);
    if ((fl1 & O_NONBLOCK) == 0) die("FAIL_GETFL1\n", 9);
    if (sc6(SYS_fcntl, fd, F_SETFL, 0, 0, 0, 0) != 0) die("FAIL_SETFL0\n", 10);

    /* 2. T13 + T11-b: 32 KiB exact inline read, single-page stateless pread64, > 32 KiB vm_write read. */
    if (sc6(SYS_read, fd, (long)g_buf, 32768, 0, 0, 0) != 32768) die("FAIL_RD32K\n", 11);
    check_pattern(g_buf, 0, 32768, "FAIL_RD32K_PAT\n", 12);
    if (sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0) != 32768) die("FAIL_POS32K\n", 13);

    /* Second 32 KiB read hits BKL-free path (relatime now fresh). */
    if (sc6(SYS_read, fd, (long)g_buf, 32768, 0, 0, 0) != 32768) die("FAIL_RD32K_2\n", 14);
    check_pattern(g_buf, 32768, 32768, "FAIL_RD32K_2_PAT\n", 15);
    if (sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0) != 65536) die("FAIL_POS64K\n", 16);

    /* Single-page pread64 (stateless inline_out cap) + hostile PROT_NONE EFAULT + negative offset. */
    if (sc6(SYS_pread64, fd, (long)g_buf, 1024, 12345, 0, 0) != 1024) die("FAIL_PREAD_1P\n", 17);
    check_pattern(g_buf, 12345, 1024, "FAIL_PREAD_1P_PAT\n", 18);
    if (sc6(SYS_pread64, fd, (long)(guarded + 128 * 1024), 1024, 0, 0, 0) != -EFAULT)
        die("FAIL_PREAD_EF\n", 19);
    if (sc6(SYS_pread64, fd, (long)g_buf, 16, -1, 0, 0) != -EINVAL) die("FAIL_PREAD_NEG\n", 20);
    if (sc6(SYS_read, fd, (long)(guarded + 128 * 1024), 0, 0, 0, 0) != 0) die("FAIL_RD0\n", 21);

    /* Multi-page read straddling RW -> PROT_NONE at 32 KiB window (16 KiB RW + 16 KiB PROT_NONE):
     * safe_probe_writable must reject the unmapped tail page and kernel must return exact 16 KiB
     * partial read with f_pos advancing by 16 KiB! */
    if (sc6(SYS_lseek, fd, 1000, SEEK_SET, 0, 0, 0) != 1000) die("FAIL_SEEK1000\n", 22);
    uint8_t *straddle = guarded + 112 * 1024; /* 16 KiB before PROT_NONE */
    long part = sc6(SYS_read, fd, (long)straddle, 32768, 0, 0, 0);
    if (part != 16384) die("FAIL_PART_RD\n", 23);
    check_pattern(straddle, 1000, 16384, "FAIL_PART_PAT\n", 24);
    if (sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0) != 17384) die("FAIL_PART_POS\n", 25);

    /* Byte-0 fault must return -EFAULT and leave f_pos untouched at 17384. */
    if (sc6(SYS_read, fd, (long)(guarded + 128 * 1024), 4096, 0, 0, 0) != -EFAULT)
        die("FAIL_RD_EF\n", 26);
    if (sc6(SYS_lseek, fd, 0, SEEK_CUR, 0, 0, 0) != 17384) die("FAIL_RD_EF_POS\n", 27);

    /* Full 128 KiB (> 32 KiB inline window) BKL-free read via vm_write_partial. */
    if (sc6(SYS_lseek, fd, 0, SEEK_SET, 0, 0, 0) != 0) die("FAIL_SEEK0\n", 28);
    if (sc6(SYS_read, fd, (long)g_buf, BIG_SIZE, 0, 0, 0) != BIG_SIZE) die("FAIL_RD128K\n", 29);
    check_pattern(g_buf, 0, BIG_SIZE, "FAIL_RD128K_PAT\n", 30);
    /* EOF into bad pointer must still return 0 (not EFAULT). */
    if (sc6(SYS_read, fd, (long)(guarded + 128 * 1024), 4096, 0, 0, 0) != 0)
        die("FAIL_EOF_BADPTR\n", 31);

    /* 3. T13 32 KiB getdents64. */
    int dfd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/data", O_RDONLY | O_DIRECTORY, 0, 0, 0);
    if (dfd < 0) die("FAIL_OPEN_DIR\n", 32);
    if (sc6(SYS_getdents64, dfd, (long)g_buf, 32768, 0, 0, 0) <= 0) die("FAIL_DENTS\n", 33);
    sc6(SYS_close, dfd, 0, 0, 0, 0, 0);

    /* 4. T13 (16 KiB inline_in) + T11-a (128 KiB off-BKL write + EFAULT/partial fault). */
    int wfd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/data/out.bin",
                       O_RDWR | O_CREAT | O_TRUNC, 0644, 0, 0);
    if (wfd < 0) die("FAIL_OPEN_OUT\n", 34);
    for (size_t i = 0; i < BIG_SIZE; i++) g_wbuf[i] = (uint8_t)(pattern_byte(i) ^ 0x5au);

    /* 16 KiB exact inline-in write. */
    if (sc6(SYS_write, wfd, (long)g_wbuf, 16384, 0, 0, 0) != 16384) die("FAIL_WR16K\n", 35);
    /* Remaining 112 KiB (> 16 KiB) via T11-a off-BKL vm_read_partial + pwrite. */
    if (sc6(SYS_write, wfd, (long)(g_wbuf + 16384), BIG_SIZE - 16384, 0, 0, 0) != BIG_SIZE - 16384)
        die("FAIL_WR112K\n", 36);
    /* Byte-0 write fault returns -EFAULT cleanly. */
    if (sc6(SYS_pwrite64, wfd, (long)(guarded + 128 * 1024), 4096, 0, 0, 0) != -EFAULT)
        die("FAIL_WR_EF\n", 37);
    /* Partial write straddling RW -> PROT_NONE writes exact readable 16 KiB prefix. */
    for (size_t i = 0; i < 16384; i++) straddle[i] = (uint8_t)(i & 0xffu);
    if (sc6(SYS_pwrite64, wfd, (long)straddle, 32768, 0, 0, 0) != 16384) die("FAIL_WR_PART\n", 38);
    /* Verify written content via pread64. */
    if (sc6(SYS_pread64, wfd, (long)g_buf, BIG_SIZE, 0, 0, 0) != BIG_SIZE) die("FAIL_RD_OUT\n", 39);
    for (size_t i = 0; i < 16384; i++) {
        if (g_buf[i] != (uint8_t)(i & 0xffu)) die("FAIL_OUT_HEAD\n", 40);
    }
    for (size_t i = 16384; i < BIG_SIZE; i++) {
        if (g_buf[i] != g_wbuf[i]) die("FAIL_OUT_TAIL\n", 41);
    }
    sc6(SYS_close, wfd, 0, 0, 0, 0, 0);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/data/out.bin", 0, 0, 0, 0) != 0)
        die("FAIL_UNLINK\n", 42);

    /* 5. Multi-threaded parallel BKL-free pread64/read/fcntl + RoFileCache reuse. */
    for (int i = 0; i < 4; i++) {
        g_workers[i].shared_fd = fd;
        g_workers[i].id = i;
        g_workers[i].done = 0;
        g_workers[i].failed = 0;
        long tid = spawn_thread(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD,
                                g_worker_stacks[i] + sizeof(g_worker_stacks[i]),
                                worker_fn, &g_workers[i]);
        if (tid <= 0) die("FAIL_CLONE\n", 43);
    }
    for (int i = 0; i < 4; i++) {
        while (__atomic_load_n(&g_workers[i].done, __ATOMIC_ACQUIRE) == 0u) {
            sc6(SYS_futex, (long)&g_workers[i].done, FUTEX_WAIT, 0, 0, 0, 0);
        }
        if (g_workers[i].failed != 0) die("FAIL_WORKER\n", 44 + g_workers[i].failed);
    }

    /* 6. inotify watch gating: adding IN_ACCESS disables T11-b fast read so IN_ACCESS fires! */
    int ifd = (int)sc6(SYS_inotify_init1, IN_NONBLOCK | O_CLOEXEC, 0, 0, 0, 0, 0);
    if (ifd < 0) die("FAIL_INOTIFY_INIT\n", 60);
    int wd = (int)sc6(SYS_inotify_add_watch, ifd, (long)"/data/big.bin", IN_ACCESS, 0, 0, 0);
    if (wd < 0) die("FAIL_INOTIFY_ADD\n", 61);
    if (sc6(SYS_pread64, fd, (long)g_buf, 1024, 0, 0, 0) != 1024) die("FAIL_INOTIFY_PREAD\n", 62);
    long ev = sc6(SYS_read, ifd, (long)g_buf, 4096, 0, 0, 0);
    if (ev < 16) die("FAIL_INOTIFY_EV\n", 63);
    sc6(SYS_close, ifd, 0, 0, 0, 0, 0);
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);

    write_str(1, "OK_ROUTE_A\n");
    sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    let cc_status = Command::new(&cc)
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-fno-stack-protector",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(&guest_bin_path)
        .arg(&guest_src_path)
        .status()
        .expect("compile route_a guest");
    assert!(cc_status.success(), "route_a guest compile failed");

    std::fs::create_dir_all(rootfs_dir.join("data")).unwrap();
    std::fs::copy(&guest_bin_path, rootfs_dir.join("route_a_guest")).unwrap();
    let big: Vec<u8> = (0..(128 * 1024))
        .map(|i| (((i * 31) ^ (i >> 7)) & 0xff) as u8)
        .collect();
    std::fs::write(rootfs_dir.join("data/big.bin"), &big).unwrap();

    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&tar_path)
        .arg("-C")
        .arg(&rootfs_dir)
        .arg(".")
        .status()
        .expect("tar");
    assert!(tar_status.success());

    let import = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args(["--rootfs", store_dir.to_str().unwrap(), "--import"])
        .arg(&tar_path)
        .output()
        .expect("import store");
    assert!(import.status.success(), "import: {}", stderr(&import));

    for (label, zygote_val) in [("zygote", "1"), ("direct", "0")] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args([
                "--tier",
                "3",
                "--rootfs",
                store_dir.to_str().unwrap(),
                "--native-guest",
                helper_path.to_str().unwrap(),
                "--",
                "/route_a_guest",
            ])
            .env("APPINE_NATIVE_EXEC", "1")
            .env("APPINE_NATIVE_ZYGOTE", zygote_val)
            .output()
            .expect("run route_a guest");
        let out_s = stdout(&out);
        let err_s = stderr(&out);
        assert!(
            out.status.success() && out_s.contains("OK_ROUTE_A"),
            "tier3_route_a ({label}) failed (status={:?}):\nstdout:\n{out_s}\nstderr:\n{err_s}",
            out.status
        );
    }
}

fn proc_status_field(pid: i32, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix(key).map(|rest| rest.trim().to_string()))
}

fn proc_children_of(ppid: i32) -> Vec<i32> {
    let ppid_s = ppid.to_string();
    let mut out = Vec::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if proc_status_field(pid, "PPid:").as_deref() == Some(ppid_s.as_str()) {
            out.push(pid);
        }
    }
    out.sort_unstable();
    out
}

fn wait_for_children_count(ppid: i32, expected: usize) -> Vec<i32> {
    let mut kids = Vec::new();
    for _ in 0..50 {
        kids = proc_children_of(ppid);
        if kids.len() == expected {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    kids
}

fn find_zygote_child(parent_pid: i32, helper_name: &str) -> i32 {
    for pid in proc_children_of(parent_pid) {
        let Ok(cmd) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let cmd_s = String::from_utf8_lossy(&cmd);
        if cmd_s.contains(helper_name) && cmd_s.contains("--zygote") {
            return pid;
        }
    }
    panic!("expected live --zygote helper under parent pid {parent_pid}");
}

#[test]
fn tier3_t14_zygote_warm_spare_lifecycle_gating_recovery_and_reclaim() {
    use std::time::Duration;
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    let Some(cc) = find_c_compiler() else {
        eprintln!("skipping tier3_t14_zygote_warm_spare: no C compiler");
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_t14.so");
    let (_, guest_src_base) = output("tier3_t14_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_t14_bin");
    let (_, store_dir) = output("tier3_t14_store");
    let (_, empty_dir) = output("tier3_t14_empty");
    let (_, tar_base) = output("tier3_t14_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        store_dir.clone(),
        empty_dir.clone(),
        tar_path.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>

#define SYS_mkdirat      34
#define SYS_mount        40
#define SYS_openat       56
#define SYS_close        57
#define SYS_read         63
#define SYS_write        64
#define SYS_exit_group   94
#define SYS_getpid       172
#define SYS_clone        220
#define SYS_execve       221
#define SYS_mmap         222
#define SYS_wait4        260

#define AT_FDCWD         (-100)
#define O_WRONLY         1
#define PROT_READ        1
#define PROT_WRITE       2
#define MAP_PRIVATE      0x02
#define MAP_ANONYMOUS    0x20
#define SIGCHLD          17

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
                     : "memory", "cc");
    return x0;
}

static void write_str(const char *s) {
    long n = 0;
    while (s[n]) n++;
    sc6(SYS_write, 1, (long)s, n, 0, 0, 0);
}

static int streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

static long spawn_mode(const char *self, const char *arg, char *const envp[]) {
    long pid = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (pid < 0) sc6(SYS_exit_group, 20, 0, 0, 0, 0, 0);
    if (pid == 0) {
        char *argv_w[3] = { (char *)self, (char *)arg, (char *)0 };
        sc6(SYS_execve, (long)self, (long)argv_w, (long)envp, 0, 0, 0);
        sc6(SYS_exit_group, 127, 0, 0, 0, 0, 0);
    }
    return pid;
}

static void wait_ok(long pid) {
    int st = 0;
    long w = sc6(SYS_wait4, pid, (long)&st, 0, 0, 0, 0);
    if (w != pid || (st & 0x7f) != 0 || ((st >> 8) & 0xff) != 0) {
        write_str("WAIT_FAIL\n");
        sc6(SYS_exit_group, 30, 0, 0, 0, 0, 0);
    }
}

void _start_c(uint64_t *sp) {
    uint64_t argc = sp[0];
    char **argv = (char **)(sp + 1);
    const char *self = (argc > 0 && argv[0]) ? argv[0] : "/t14_guest";
    const char *mode = (argc > 1 && argv[1]) ? argv[1] : "worker";

    if (streq(mode, "worker")) {
        if (sc6(SYS_getpid, 0, 0, 0, 0, 0, 0) <= 0) {
            sc6(SYS_exit_group, 2, 0, 0, 0, 0, 0);
        }
        sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "hold_child")) {
        write_str("CHILD_READY\n");
        char b = 0;
        sc6(SYS_read, 0, (long)&b, 1, 0, 0, 0);
        sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }

    if (streq(mode, "hold")) {
        write_str("READY\n");
        char *env_native[2] = { (char *)"APPINE_NATIVE_EXEC=1", (char *)0 };
        for (;;) {
            char cmd = 0;
            long r = sc6(SYS_read, 0, (long)&cmd, 1, 0, 0, 0);
            if (r <= 0 || cmd == 'q') break;
            if (cmd == 'h') {
                /* Spawn a holding child sharing stdin so host can observe spare PID takeover. */
                long cpid = spawn_mode(self, "hold_child", env_native);
                /* Wait for child to finish once host sends 'c' (read by child) or closes. */
                wait_ok(cpid);
                write_str("CHILD_DONE\n");
            } else if (cmd == 'w') {
                long cpid = spawn_mode(self, "worker", env_native);
                wait_ok(cpid);
                write_str("WORKER_OK\n");
            } else if (cmd == 'b') {
                long pids[6];
                for (int i = 0; i < 6; i++) {
                    pids[i] = spawn_mode(self, "worker", env_native);
                }
                for (int i = 0; i < 6; i++) {
                    wait_ok(pids[i]);
                }
                write_str("BURST_OK\n");
            } else if (cmd == 'o') {
                /* Trigger cgroup memory.high -> handle_memory_high -> reclaim_dbt_memory ->
                 * drop_zygote_spare_nonblocking() under the BKL. */
                sc6(SYS_mkdirat, AT_FDCWD, (long)"/cg", 0755, 0, 0, 0);
                long mr = sc6(SYS_mount, (long)"cgroup2", (long)"/cg", (long)"cgroup2", 0, 0, 0);
                if (mr < 0) {
                    write_str("CG_MOUNT_FAIL\n");
                    sc6(SYS_exit_group, 41, 0, 0, 0, 0, 0);
                }
                int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/cg/cgroup.subtree_control", O_WRONLY, 0, 0, 0);
                if (fd >= 0) {
                    sc6(SYS_write, fd, (long)"+memory", 7, 0, 0, 0);
                    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
                }
                sc6(SYS_mkdirat, AT_FDCWD, (long)"/cg/sub", 0755, 0, 0, 0);
                fd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/cg/sub/cgroup.procs", O_WRONLY, 0, 0, 0);
                if (fd < 0) {
                    write_str("CG_PROCS_FAIL\n");
                    sc6(SYS_exit_group, 42, 0, 0, 0, 0, 0);
                }
                sc6(SYS_write, fd, (long)"0", 1, 0, 0, 0);
                sc6(SYS_close, fd, 0, 0, 0, 0, 0);
                /* Touch 1 MiB private anon so child cgroup usage > 4096 B triggers memory.high. */
                long p = sc6(SYS_mmap, 0, 1048576, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (p > 0) {
                    volatile uint8_t *buf = (volatile uint8_t *)(uintptr_t)p;
                    for (long off = 0; off < 1048576; off += 4096) buf[off] = 1;
                }
                fd = (int)sc6(SYS_openat, AT_FDCWD, (long)"/cg/sub/memory.high", O_WRONLY, 0, 0, 0);
                if (fd < 0) {
                    write_str("CG_HIGH_FAIL\n");
                    sc6(SYS_exit_group, 43, 0, 0, 0, 0, 0);
                }
                sc6(SYS_write, fd, (long)"4096", 4, 0, 0, 0);
                sc6(SYS_close, fd, 0, 0, 0, 0, 0);
                write_str("OOM_HIGH_OK\n");
            }
        }
        sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    }

    sc6(SYS_exit_group, 1, 0, 0, 0, 0, 0);
}

__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  b _start_c\n"
);
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    let cc_status = Command::new(&cc)
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-builtin",
            "-nostdlib",
            "-static",
            "-no-pie",
            "-fno-stack-protector",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(&guest_bin_path)
        .arg(&guest_src_path)
        .status()
        .expect("compile t14 guest");
    assert!(cc_status.success(), "t14 guest compile failed");

    std::fs::create_dir_all(&empty_dir).unwrap();
    std::fs::copy(&guest_bin_path, empty_dir.join("t14_guest")).unwrap();
    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&tar_path)
        .arg("-C")
        .arg(&empty_dir)
        .arg(".")
        .status()
        .expect("tar");
    assert!(tar_status.success());

    let import = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .args(["--rootfs", store_dir.to_str().unwrap(), "--import"])
        .arg(&tar_path)
        .output()
        .expect("import store");
    assert!(import.status.success(), "import: {}", stderr(&import));

    let read_open_fds = |pid: i32| -> Vec<u32> {
        let mut fds: Vec<u32> = std::fs::read_dir(format!("/proc/{pid}/fd"))
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
                    .collect()
            })
            .unwrap_or_default();
        fds.sort_unstable();
        fds
    };
    let helper_name = helper_path.file_name().unwrap().to_str().unwrap();

    // A + B + C + E(OOM memory.high): live warm-spare creation, exact spare PID handoff + refill,
    // external SIGKILL spare death recovery, 6-way parallel burst fallback, and memory.high drop.
    {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::process::Stdio;
        let mut child = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args([
                "--tier",
                "3",
                "--rootfs",
                store_dir.to_str().unwrap(),
                "--native-guest",
                helper_path.to_str().unwrap(),
                "--",
                "/t14_guest",
                "hold",
            ])
            .env("APPINE_NATIVE_EXEC", "1")
            .env_remove("APPINE_NATIVE_MAX_PROCS")
            .env_remove("APPINE_NATIVE_ZYGOTE_SPARE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn t14 hold");
        let appine_pid = child.id() as i32;
        let mut stdin = child.stdin.take().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY");
        assert_eq!(line, "READY\n");

        let zpid = find_zygote_child(appine_pid, helper_name);
        let z_filters =
            proc_status_field(zpid, "Seccomp_filters:").and_then(|s| s.parse::<u32>().ok());

        // Wait up to 500 ms for the background 1-slot warm spare to appear alongside the active helper.
        let kids = wait_for_children_count(zpid, 2);
        assert_eq!(
            kids.len(),
            2,
            "expected 1 active helper + 1 warm spare under --zygote, got {kids:?}"
        );
        // Active helper has fd 3 (SHM); idle warm spare has only fds 0..2 and 4 (no fd 3!).
        let spare_pid1 = *kids
            .iter()
            .find(|&&p| !read_open_fds(p).contains(&3))
            .unwrap_or_else(|| panic!("expected idle warm spare without fd 3 among {kids:?}"));
        let active_pid = *kids.iter().find(|&&p| p != spare_pid1).unwrap();
        let spare_fds = read_open_fds(spare_pid1);
        assert!(
            spare_fds.iter().all(|&fd| fd <= 4),
            "warm spare leaked host fds >= 5: {spare_fds:?}"
        );
        assert_eq!(
            proc_status_field(spare_pid1, "Seccomp:").as_deref(),
            Some("2")
        );
        assert_eq!(
            proc_status_field(spare_pid1, "NoNewPrivs:").as_deref(),
            Some("1")
        );
        if let (Some(zf), Some(sf)) = (
            z_filters,
            proc_status_field(spare_pid1, "Seccomp_filters:").and_then(|s| s.parse::<u32>().ok()),
        ) {
            assert_eq!(sf, zf, "warm spare must inherit --zygote seccomp filter");
        }

        // Trigger a holding child spawn: verify spare_pid1 is CONSUMED (gains fd 3!) and a fresh
        // replacement spare_pid2 != spare_pid1 appears!
        stdin.write_all(b"h").unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).expect("read CHILD_READY");
        assert_eq!(line, "CHILD_READY\n");

        let kids3 = wait_for_children_count(zpid, 3);
        assert_eq!(
            kids3.len(),
            3,
            "expected 2 active helpers + 1 replacement warm spare, got {kids3:?}"
        );
        assert!(
            kids3.contains(&spare_pid1) && read_open_fds(spare_pid1).contains(&3),
            "expected warm spare {spare_pid1} to be handed off and map SHM fd 3 (fds={:?})",
            read_open_fds(spare_pid1)
        );
        let spare_pid2 = *kids3
            .iter()
            .find(|&&p| p != active_pid && p != spare_pid1)
            .expect("expected fresh replacement spare");
        assert!(!read_open_fds(spare_pid2).contains(&3));

        // Release hold_child (consumes 1 byte from shared stdin).
        stdin.write_all(b"x").unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).expect("read CHILD_DONE");
        assert_eq!(line, "CHILD_DONE\n");

        // B. Hostile SIGKILL of idle spare_pid2: must auto-reap (no zombie) and next spawn must
        //    recover cleanly via sync SYS_clone and refill spare_pid3.
        assert_eq!(unsafe { kill(spare_pid2, 9) }, 0);
        let mut spare2_gone = false;
        for _ in 0..50 {
            if !proc_children_of(zpid).contains(&spare_pid2) {
                spare2_gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            spare2_gone,
            "killed warm spare {spare_pid2} did not auto-reap"
        );
        stdin.write_all(b"w").unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).expect("read WORKER_OK");
        assert_eq!(line, "WORKER_OK\n");

        let kids_after_recover = wait_for_children_count(zpid, 2);
        assert_eq!(
            kids_after_recover.len(),
            2,
            "expected replacement warm spare after recovery, got {kids_after_recover:?}"
        );

        // C. 6-way parallel burst spawn: must succeed and settle back to 1 active + 1 spare.
        stdin.write_all(b"b").unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).expect("read BURST_OK");
        assert_eq!(line, "BURST_OK\n");
        let kids_after_burst = wait_for_children_count(zpid, 2);
        assert_eq!(
            kids_after_burst.len(),
            2,
            "expected 1 active + 1 spare after 6-way burst, got {kids_after_burst:?}"
        );

        // E. Trigger cgroup memory.high -> handle_memory_high -> reclaim_dbt_memory ->
        //    drop_zygote_spare_nonblocking(): idle warm spare must be reaped while hold stays alive.
        stdin.write_all(b"o").unwrap();
        stdin.flush().unwrap();
        line.clear();
        reader.read_line(&mut line).expect("read OOM_HIGH_OK");
        assert_eq!(line, "OOM_HIGH_OK\n");
        let after_oom = wait_for_children_count(zpid, 1);
        assert!(
            after_oom == vec![active_pid],
            "expected OOM memory.high reclaim to drop idle warm spare, remaining={after_oom:?}"
        );

        stdin.write_all(b"q").unwrap();
        stdin.flush().unwrap();
        drop(stdin);
        let out = child.wait_with_output().expect("wait t14 hold");
        assert!(
            out.status.success(),
            "t14 hold failed: status={:?}\nstderr:\n{}",
            out.status,
            stderr(&out)
        );
    }

    // D. Cap & env gating: caps 16 and 32 and APPINE_NATIVE_ZYGOTE_SPARE=0 must spawn 0 spares;
    //    caps 33 and 0 must spawn 1 warm spare.
    for (label, max_procs, spare_env, expect_spare) in [
        ("cap_16", Some("16"), None, false),
        ("cap_32", Some("32"), None, false),
        ("toggle_off", None, Some("0"), false),
        ("cap_33", Some("33"), None, true),
        ("cap_0", Some("0"), None, true),
    ] {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::process::Stdio;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_appine-run"));
        cmd.args([
            "--tier",
            "3",
            "--rootfs",
            store_dir.to_str().unwrap(),
            "--native-guest",
            helper_path.to_str().unwrap(),
            "--",
            "/t14_guest",
            "hold",
        ])
        .env("APPINE_NATIVE_EXEC", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        if let Some(v) = max_procs {
            cmd.env("APPINE_NATIVE_MAX_PROCS", v);
        } else {
            cmd.env_remove("APPINE_NATIVE_MAX_PROCS");
        }
        if let Some(v) = spare_env {
            cmd.env("APPINE_NATIVE_ZYGOTE_SPARE", v);
        } else {
            cmd.env_remove("APPINE_NATIVE_ZYGOTE_SPARE");
        }
        let mut child = cmd.spawn().expect("spawn gating check");
        let appine_pid = child.id() as i32;
        let mut stdin = child.stdin.take().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY");
        assert_eq!(line, "READY\n");

        let zpid = find_zygote_child(appine_pid, helper_name);
        if expect_spare {
            let kids = wait_for_children_count(zpid, 2);
            assert_eq!(
                kids.len(),
                2,
                "gating ({label}): expected warm spare, got {kids:?}"
            );
        } else {
            std::thread::sleep(Duration::from_millis(80));
            let kids = proc_children_of(zpid);
            assert_eq!(
                kids.len(),
                1,
                "gating ({label}): expected 0 warm spares (1 active helper only), got {kids:?}"
            );
        }

        stdin.write_all(b"q").unwrap();
        stdin.flush().unwrap();
        drop(stdin);
        let out = child.wait_with_output().expect("wait gating check");
        assert!(
            out.status.success(),
            "gating ({label}) failed: status={:?}\nstderr:\n{}",
            out.status,
            stderr(&out)
        );
    }

    // F. Isolated subprocess testing in-process Machine::trim_memory() and Machine::shutdown()
    //    synchronous warm-spare reaping against the real compiled libappine_native_guest.so.
    let sub = Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "tier3_t14_inproc_trim_and_shutdown",
            "--ignored",
            "--nocapture",
        ])
        .env("APPINE_T14_HELPER", &helper_path)
        .env("APPINE_T14_STORE", &store_dir)
        .output()
        .expect("run inproc trim/shutdown subtest");
    assert!(
        sub.status.success(),
        "tier3_t14_inproc_trim_and_shutdown failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&sub),
        stderr(&sub)
    );
}

#[test]
#[ignore = "invoked in isolation by tier3_t14_zygote_warm_spare_lifecycle_gating_recovery_and_reclaim"]
fn tier3_t14_inproc_trim_and_shutdown() {
    use appine_kernel::{Machine, MachineOptions, Power, Stdio, Tier};
    use std::time::Duration;

    let helper_path = PathBuf::from(std::env::var_os("APPINE_T14_HELPER").unwrap());
    let store_dir = PathBuf::from(std::env::var_os("APPINE_T14_STORE").unwrap());
    let helper_name = helper_path.file_name().unwrap().to_str().unwrap();

    let machine = Machine::start(&MachineOptions {
        tier: Tier::Native,
        native_guest: Some(helper_path.clone()),
        rootfs: Some(store_dir),
        dbt_cache_dir: None,
        memory_limit: None,
        low_port_offset: None,
        always_map_low_ports: false,
        exception_trace: false,
    })
    .expect("Machine::start Tier::Native");
    let console = machine.open_console(24, 80).expect("open_console");
    let _pid = machine
        .spawn(
            b"/t14_guest",
            &[b"/t14_guest".to_vec(), b"hold".to_vec()],
            &[b"APPINE_NATIVE_EXEC=1".to_vec()],
            Stdio::Console(console),
        )
        .expect("spawn hold");

    let zpid = find_zygote_child(std::process::id() as i32, helper_name);
    let before_trim = wait_for_children_count(zpid, 2);
    assert_eq!(
        before_trim.len(),
        2,
        "expected active helper + warm spare before trim_memory, got {before_trim:?}"
    );

    // 1. Machine::trim_memory() synchronously drops and reaps the idle warm spare.
    machine.trim_memory();
    let after_trim = proc_children_of(zpid);
    assert_eq!(
        after_trim.len(),
        1,
        "expected Machine::trim_memory() to reap warm spare synchronously, got {after_trim:?}"
    );

    // 2. Spawning a worker refills the 1-slot warm spare.
    let console2 = machine.open_console(24, 80).expect("open_console 2");
    let wpid = machine
        .spawn(
            b"/t14_guest",
            &[b"/t14_guest".to_vec(), b"worker".to_vec()],
            &[b"APPINE_NATIVE_EXEC=1".to_vec()],
            Stdio::Console(console2),
        )
        .expect("spawn worker");
    let _ = machine.wait(wpid);
    let after_refill = wait_for_children_count(zpid, 2);
    assert_eq!(
        after_refill.len(),
        2,
        "expected warm spare refill after post-trim worker spawn, got {after_refill:?}"
    );

    // 3. Machine::shutdown() synchronously reaps both live helpers and the idle warm spare.
    machine.shutdown(Power::PowerOff, Duration::from_secs(2));
    drop(machine);
    let after_shutdown = proc_children_of(zpid);
    assert!(
        after_shutdown.is_empty(),
        "expected 0 children under --zygote after Machine::shutdown(), got {after_shutdown:?}"
    );
}

#[test]
fn tier3_phase9_inline_io_mt_fast_fds_and_epoll_eperm() {
    let Some(cc) = find_c_compiler() else {
        eprintln!("skipping tier3_phase9_inline_io_mt_fast_fds_and_epoll_eperm: no C compiler");
        return;
    };

    let (_, helper_path) = output("libappine_native_guest_p9.so");
    let (_, guest_src_base) = output("tier3_p9_guest");
    let guest_src_path = guest_src_base.with_extension("c");
    let (_, guest_bin_path) = output("tier3_p9_bin");
    let (_, rootfs_dir) = output("tier3_p9_rootfs");
    let (_, tar_base) = output("tier3_p9_tar");
    let tar_path = tar_base.with_extension("tar.gz");
    let (_, store_dir) = output("tier3_p9_store");
    let _cleanup = TempPaths(vec![
        helper_path.clone(),
        guest_src_path.clone(),
        guest_bin_path.clone(),
        rootfs_dir.clone(),
        tar_path.clone(),
        store_dir.clone(),
    ]);

    build_native_guest_helper(&cc, &helper_path);

    const GUEST_SRC: &str = r#"
#include <stdint.h>
#include <stddef.h>

#define SYS_epoll_create1  20
#define SYS_epoll_ctl      21
#define SYS_epoll_pwait    22
#define SYS_dup            23
#define SYS_fcntl          25
#define SYS_mkdirat        34
#define SYS_unlinkat       35
#define SYS_fchmodat       53
#define SYS_openat         56
#define SYS_close          57
#define SYS_pipe2          59
#define SYS_read           63
#define SYS_write          64
#define SYS_fstat          80
#define SYS_utimensat      88
#define SYS_exit           93
#define SYS_exit_group     94
#define SYS_futex          98
#define SYS_sigaltstack    132
#define SYS_rt_sigaction   134
#define SYS_rt_sigprocmask 135
#define SYS_clone          220
#define SYS_mmap           222
#define SYS_preadv2        286
#define SYS_pwritev2       287

#define AT_FDCWD           (-100)
#define AT_REMOVEDIR       0x200
#define O_RDONLY           0
#define O_RDWR             2
#define O_CREAT            0100
#define O_TRUNC            01000
#define O_NONBLOCK         04000
#define O_NOATIME          01000000
#define O_PATH             010000000
#define F_GETFD            1
#define F_GETFL            3
#define F_SETFL            4
#define EPOLL_CTL_ADD      1
#define EPOLL_CTL_DEL      2
#define EPOLLIN            1u
#define RWF_NOAPPEND       0x20
#define SIGUSR1            10
#define SIG_BLOCK          0
#define SIG_UNBLOCK        1
#define SIG_SETMASK        2
#define SS_DISABLE         2u
#define PROT_NONE          0
#define PROT_READ          1
#define PROT_WRITE         2
#define MAP_PRIVATE        0x02
#define MAP_ANONYMOUS      0x20
#define EPERM              1
#define EBADF              9
#define EFAULT             14
#define CLONE_VM           0x00000100ULL
#define CLONE_FS           0x00000200ULL
#define CLONE_FILES        0x00000400ULL
#define CLONE_SIGHAND      0x00000800ULL
#define CLONE_THREAD       0x00010000ULL
#define FUTEX_WAIT         0
#define FUTEX_WAKE         1

struct k_iovec { void *base; size_t len; };
struct k_sigaction { uint64_t handler; uint64_t flags; uint64_t restorer; uint64_t mask; };
struct k_stack { uint64_t sp; uint32_t flags; uint32_t pad; uint64_t size; };
struct k_epoll_event { uint32_t events; uint32_t pad; uint64_t data; };
struct k_timespec { int64_t sec; int64_t nsec; };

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
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
}

static void die(const char *msg, int code) {
    size_t n = 0;
    while (msg[n]) n++;
    sc6(SYS_write, 2, (long)msg, (long)n, 0, 0, 0);
    sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    for (;;) {}
}

extern long spawn_thread(uint64_t flags, void *stack_top, void (*fn)(void *), void *arg);
__asm__(
    ".global spawn_thread\n"
    ".type spawn_thread, %function\n"
    "spawn_thread:\n"
    "  stp x29, x30, [sp, #-32]!\n"
    "  stp x19, x20, [sp, #16]\n"
    "  mov x19, x2\n"
    "  mov x20, x3\n"
    "  mov x8, #220\n"
    "  mov x2, #0\n"
    "  mov x3, #0\n"
    "  mov x4, #0\n"
    "  svc #0\n"
    "  cbnz x0, 1f\n"
    "  mov x0, x20\n"
    "  blr x19\n"
    "  mov x0, #0\n"
    "  mov x8, #93\n"
    "  svc #0\n"
    "1:\n"
    "  ldp x19, x20, [sp, #16]\n"
    "  ldp x29, x30, [sp], #32\n"
    "  ret\n"
);

static void dummy_sig_handler(int s) { (void)s; }

struct WorkerArg {
    int id;
    int epfd;
    int shared_ro_fd;
    volatile uint32_t *done;
    volatile int *fail_code;
};

static void fmt_ro_path(char *dst, int idx) {
    const char *pfx = "/ro/f";
    int n = 0;
    while (pfx[n]) { dst[n] = pfx[n]; n++; }
    dst[n++] = (char)('0' + (idx / 100) % 10);
    dst[n++] = (char)('0' + (idx / 10) % 10);
    dst[n++] = (char)('0' + idx % 10);
    dst[n] = '\0';
}

static void mt_worker(void *arg) {
    struct WorkerArg *w = (struct WorkerArg *)arg;
    char path[32];
    uint8_t buf[64];
    uint8_t st[128];
    struct k_epoll_event ev;
    ev.events = EPOLLIN;
    ev.pad = 0;
    ev.data = (uint64_t)w->id;

    for (int iter = 0; iter < 40; iter++) {
        int idx = (w->id * 40 + iter) % 160;
        fmt_ro_path(path, idx);
        long fd = sc6(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
        if (fd < 0) { *w->fail_code = 101; break; }

        /* Exercise unshared F_SETFL + F_GETFL + epoll_ctl EPERM + fstat + read under MT CLONE_FILES. */
        if (sc6(SYS_fcntl, fd, F_SETFL, O_NONBLOCK, 0, 0, 0) != 0) { *w->fail_code = 102; break; }
        long fl = sc6(SYS_fcntl, fd, F_GETFL, 0, 0, 0, 0);
        if ((fl & O_NONBLOCK) == 0) { *w->fail_code = 103; break; }
        if (sc6(SYS_epoll_ctl, w->epfd, EPOLL_CTL_ADD, fd, (long)&ev, 0, 0) != -EPERM) {
            *w->fail_code = 104; break;
        }
        if (sc6(SYS_fstat, fd, (long)st, 0, 0, 0, 0) != 0) { *w->fail_code = 105; break; }
        long r = sc6(SYS_read, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (r != 16 || buf[0] != (uint8_t)(idx & 0xff) || buf[15] != (uint8_t)((idx ^ 0x5a) & 0xff)) {
            *w->fail_code = 106; break;
        }
        /* Also test MT rt_sigaction pure-query + bad-oact fault isolation. */
        struct k_sigaction q;
        if (sc6(SYS_rt_sigaction, SIGUSR1, 0, (long)&q, 8, 0, 0) != 0) { *w->fail_code = 107; break; }
        if (q.handler != (uint64_t)(uintptr_t)dummy_sig_handler) { *w->fail_code = 108; break; }

        /* Read from shared_ro_fd concurrently while sibling threads open/close. */
        struct k_iovec riv;
        riv.base = buf;
        riv.len = 16;
        if (sc6(SYS_preadv2, w->shared_ro_fd, (long)&riv, 1, 0, 0, 0) != 16 || buf[0] != 0) {
            *w->fail_code = 109; break;
        }
        if (sc6(SYS_close, fd, 0, 0, 0, 0, 0) != 0) { *w->fail_code = 110; break; }
    }
    __atomic_fetch_add(w->done, 1u, __ATOMIC_RELEASE);
    sc6(SYS_futex, (long)w->done, FUTEX_WAKE, 1, 0, 0, 0);
}

void _start(void) {
    /* Map an inaccessible guard page for hostile EFAULT checks. */
    long guard = sc6(SYS_mmap, 0, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard < 0) die("mmap guard\n", 1);
    long ro_page = sc6(SYS_mmap, 0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro_page < 0) die("mmap ro\n", 2);

    /* 1. T16: rt_sigaction set-only, query-only, swap, and EFAULT-before-mutation. */
    struct k_sigaction act = { (uint64_t)(uintptr_t)dummy_sig_handler, 0, 0, 0 };
    struct k_sigaction old = { 0, 0, 0, 0 };
    if (sc6(SYS_rt_sigaction, SIGUSR1, (long)&act, 0, 8, 0, 0) != 0) die("sigact set\n", 3);
    if (sc6(SYS_rt_sigaction, SIGUSR1, 0, (long)&old, 8, 0, 0) != 0) die("sigact query\n", 4);
    if (old.handler != (uint64_t)(uintptr_t)dummy_sig_handler) die("sigact handler\n", 5);
    struct k_sigaction act_ign = { 1, 0, 0, 0 };
    if (sc6(SYS_rt_sigaction, SIGUSR1, (long)&act_ign, ro_page, 8, 0, 0) != -EFAULT) {
        die("sigact ro oact\n", 6);
    }
    if (sc6(SYS_rt_sigaction, SIGUSR1, 0, (long)&old, 8, 0, 0) != 0 ||
        old.handler != (uint64_t)(uintptr_t)dummy_sig_handler) {
        die("sigact mutated on efault\n", 7);
    }
    if (sc6(SYS_rt_sigaction, SIGUSR1, guard, 0, 8, 0, 0) != -EFAULT) die("sigact bad act\n", 8);

    /* 2. T16: rt_sigprocmask set/query/swap + EFAULT-before-mutation. */
    uint64_t m_usr1 = 1ULL << (SIGUSR1 - 1);
    uint64_t m_old = 0;
    if (sc6(SYS_rt_sigprocmask, SIG_BLOCK, (long)&m_usr1, 0, 8, 0, 0) != 0) die("sigmask set\n", 9);
    if (sc6(SYS_rt_sigprocmask, SIG_SETMASK, 0, (long)&m_old, 8, 0, 0) != 0 ||
        (m_old & m_usr1) == 0) die("sigmask query\n", 10);
    if (sc6(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&m_usr1, ro_page, 8, 0, 0) != -EFAULT) {
        die("sigmask ro oset\n", 11);
    }
    m_old = 0;
    if (sc6(SYS_rt_sigprocmask, SIG_SETMASK, 0, (long)&m_old, 8, 0, 0) != 0 ||
        (m_old & m_usr1) == 0) die("sigmask mutated on efault\n", 12);
    if (sc6(SYS_rt_sigprocmask, SIG_UNBLOCK, (long)&m_usr1, (long)&m_old, 8, 0, 0) != 0) {
        die("sigmask swap\n", 13);
    }

    /* 3. T16: sigaltstack query + EFAULT-before-mutation. */
    struct k_stack oss = { 0, 0, 0, 0 };
    if (sc6(SYS_sigaltstack, 0, (long)&oss, 0, 0, 0, 0) != 0 || (oss.flags & SS_DISABLE) == 0) {
        die("sigaltstack query\n", 14);
    }
    if (sc6(SYS_sigaltstack, guard, 0, 0, 0, 0, 0) != -EFAULT) die("sigaltstack bad uss\n", 15);
    if (sc6(SYS_sigaltstack, 0, ro_page, 0, 0, 0, 0) != -EFAULT) die("sigaltstack ro uoss\n", 16);

    /* 4. T16: pwritev2 / preadv2 (musl pwrite/pread ABI) + EFAULT + single-path *at inline syscalls. */
    if (sc6(SYS_mkdirat, AT_FDCWD, (long)"/tmp_p9", 0755, 0, 0, 0) != 0) die("mkdirat\n", 17);
    if (sc6(SYS_fchmodat, AT_FDCWD, (long)"/tmp_p9", 0700, 0, 0, 0) != 0) die("fchmodat\n", 18);
    struct k_timespec ts[2] = { { 1700000000, 0 }, { 1700000001, 0 } };
    if (sc6(SYS_utimensat, AT_FDCWD, (long)"/tmp_p9", (long)ts, 0, 0, 0) != 0) die("utimensat\n", 19);
    if (sc6(SYS_unlinkat, AT_FDCWD, guard, 0, 0, 0, 0) != -EFAULT) die("unlinkat efault\n", 20);

    long rw_fd = sc6(SYS_openat, AT_FDCWD, (long)"/tmp_p9/db.bin",
                     O_RDWR | O_CREAT | O_TRUNC, 0644, 0, 0);
    if (rw_fd < 0) die("open rw\n", 21);
    static uint8_t wbuf[4096];
    static uint8_t rbuf[4096];
    for (size_t i = 0; i < sizeof(wbuf); i++) wbuf[i] = (uint8_t)((i * 13u) ^ 0xa5u);
    struct k_iovec wiv = { wbuf, sizeof(wbuf) };
    if (sc6(SYS_pwritev2, rw_fd, (long)&wiv, 1, 0, 0, RWF_NOAPPEND) != 4096) die("pwritev2 4k\n", 22);
    uint8_t tail4[4] = { 0x11, 0x22, 0x33, 0x44 };
    struct k_iovec wiv4 = { tail4, 4 };
    if (sc6(SYS_pwritev2, rw_fd, (long)&wiv4, 1, 4096, 0, RWF_NOAPPEND) != 4) die("pwritev2 4b\n", 23);
    struct k_iovec bad_iv = { (void *)(uintptr_t)guard, 16 };
    if (sc6(SYS_pwritev2, rw_fd, (long)&bad_iv, 1, 0, 0, RWF_NOAPPEND) != -EFAULT) {
        die("pwritev2 efault\n", 24);
    }
    struct k_iovec riv = { rbuf, sizeof(rbuf) };
    if (sc6(SYS_preadv2, rw_fd, (long)&riv, 1, 0, 0, 0) != 4096) die("preadv2 4k\n", 25);
    for (size_t i = 0; i < sizeof(rbuf); i++) {
        if (rbuf[i] != wbuf[i]) die("preadv2 mismatch\n", 26);
    }
    uint8_t t_out[4] = { 0 };
    struct k_iovec riv4 = { t_out, 4 };
    if (sc6(SYS_preadv2, rw_fd, (long)&riv4, 1, 4096, 0, 0) != 4 ||
        t_out[0] != 0x11 || t_out[3] != 0x44) die("preadv2 tail\n", 27);

    /* 5. T17: epoll_ctl BKL-free -EPERM + EFAULT/EBADF/O_PATH/pipe semantics. */
    long epfd = sc6(SYS_epoll_create1, 0, 0, 0, 0, 0, 0);
    if (epfd < 0) die("epoll_create1\n", 28);
    struct k_epoll_event ev = { EPOLLIN, 0, 0x1234 };
    if (sc6(SYS_epoll_ctl, epfd, EPOLL_CTL_ADD, rw_fd, (long)&ev, 0, 0) != -EPERM) {
        die("epoll rw reg eperm\n", 29);
    }
    /* Invalid event pointer MUST return -EFAULT before -EPERM. */
    if (sc6(SYS_epoll_ctl, epfd, EPOLL_CTL_ADD, rw_fd, guard, 0, 0) != -EFAULT) {
        die("epoll efault prec\n", 30);
    }
    /* Bad epfd MUST return -EBADF. */
    if (sc6(SYS_epoll_ctl, 999, EPOLL_CTL_ADD, rw_fd, (long)&ev, 0, 0) != -EBADF) {
        die("epoll bad epfd\n", 31);
    }
    long opath_fd = sc6(SYS_openat, AT_FDCWD, (long)"/tmp_p9/db.bin", O_PATH, 0, 0, 0);
    if (opath_fd < 0) die("open opath\n", 32);
    if (sc6(SYS_epoll_ctl, epfd, EPOLL_CTL_ADD, opath_fd, (long)&ev, 0, 0) != -EBADF) {
        die("epoll opath ebadf\n", 33);
    }
    sc6(SYS_close, opath_fd, 0, 0, 0, 0, 0);

    int pfds[2] = { -1, -1 };
    if (sc6(SYS_pipe2, (long)pfds, 0, 0, 0, 0, 0) != 0) die("pipe2\n", 34);
    if (sc6(SYS_epoll_ctl, epfd, EPOLL_CTL_ADD, pfds[0], (long)&ev, 0, 0) != 0) die("epoll pipe add\n", 35);
    uint8_t ping = 0x77;
    if (sc6(SYS_write, pfds[1], (long)&ping, 1, 0, 0, 0) != 1) die("pipe write\n", 36);
    struct k_epoll_event out_ev = { 0, 0, 0 };
    if (sc6(SYS_epoll_pwait, epfd, (long)&out_ev, 1, 0, 0, 8) != 1 || out_ev.data != 0x1234) {
        die("epoll_pwait\n", 37);
    }
    sc6(SYS_epoll_ctl, epfd, EPOLL_CTL_DEL, pfds[0], 0, 0, 0);
    sc6(SYS_close, pfds[0], 0, 0, 0, 0, 0);
    sc6(SYS_close, pfds[1], 0, 0, 0, 0, 0);

    /* 6. T18: open/read 160 distinct clean files (> old 128 cap) across 2 passes + dup aliased F_SETFL. */
    long ro0 = sc6(SYS_openat, AT_FDCWD, (long)"/ro/f000", O_RDONLY, 0, 0, 0);
    if (ro0 < 0) die("open ro0\n", 38);
    long dup0 = sc6(SYS_dup, ro0, 0, 0, 0, 0, 0);
    if (dup0 < 0) die("dup ro0\n", 39);
    if (sc6(SYS_fcntl, dup0, F_SETFL, O_NONBLOCK | O_NOATIME, 0, 0, 0) != 0) die("dup setfl\n", 40);
    long fl0 = sc6(SYS_fcntl, ro0, F_GETFL, 0, 0, 0, 0);
    if ((fl0 & (O_NONBLOCK | O_NOATIME)) != (O_NONBLOCK | O_NOATIME)) die("dup fl vis\n", 41);
    sc6(SYS_close, dup0, 0, 0, 0, 0, 0);

    /* 7. T17 MT CLONE_FILES stress: 4 threads concurrently open/setfl/epoll/fstat/read/close. */
    volatile uint32_t done = 0;
    volatile int fail_code = 0;
    struct WorkerArg wargs[4];
    for (int t = 0; t < 4; t++) {
        long stk = sc6(SYS_mmap, 0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stk < 0) die("mmap stack\n", 42);
        wargs[t].id = t;
        wargs[t].epfd = (int)epfd;
        wargs[t].shared_ro_fd = (int)ro0;
        wargs[t].done = &done;
        wargs[t].fail_code = &fail_code;
        uint64_t cflags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
        if (spawn_thread(cflags, (void *)(uintptr_t)(stk + 65536), mt_worker, &wargs[t]) < 0) {
            die("spawn_thread\n", 43);
        }
    }
    while (__atomic_load_n(&done, __ATOMIC_ACQUIRE) < 4u) {
        uint32_t cur = __atomic_load_n(&done, __ATOMIC_ACQUIRE);
        if (cur < 4u) sc6(SYS_futex, (long)&done, FUTEX_WAIT, (long)cur, 0, 0, 0);
    }
    if (fail_code != 0) die("mt worker failed\n", fail_code);

    /* Cleanup temp files via inline-path unlinkat. */
    sc6(SYS_close, ro0, 0, 0, 0, 0, 0);
    sc6(SYS_close, rw_fd, 0, 0, 0, 0, 0);
    sc6(SYS_close, epfd, 0, 0, 0, 0, 0);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/tmp_p9/db.bin", 0, 0, 0, 0) != 0) die("unlink file\n", 44);
    if (sc6(SYS_unlinkat, AT_FDCWD, (long)"/tmp_p9", AT_REMOVEDIR, 0, 0, 0) != 0) die("rmdir\n", 45);

    const char ok[] = "phase9 ok\n";
    sc6(SYS_write, 1, (long)ok, sizeof(ok) - 1, 0, 0, 0);
    sc6(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    for (;;) {}
}
"#;

    std::fs::write(&guest_src_path, GUEST_SRC).unwrap();
    let st = Command::new(&cc)
        .args([
            "-nostdlib",
            "-ffreestanding",
            "-fno-builtin",
            "-mno-outline-atomics",
            "-static",
            "-no-pie",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(&guest_bin_path)
        .arg(&guest_src_path)
        .status()
        .expect("compile phase9 guest");
    assert!(st.success(), "compiling phase9 guest failed");

    create_empty_rootfs_tar(&rootfs_dir, &tar_path);
    let _ = std::fs::remove_dir_all(&store_dir);
    appine_kernel::import_rootfs(&store_dir, &tar_path).unwrap();
    let bin_bytes = std::fs::read(&guest_bin_path).unwrap();
    appine_kernel::write_file(&store_dir, "/p9_guest", &bin_bytes, 0o755, true, 0, 0).unwrap();
    for idx in 0..160u32 {
        let mut data = [0u8; 16];
        data[0] = (idx & 0xff) as u8;
        data[15] = ((idx ^ 0x5a) & 0xff) as u8;
        let path = format!("/ro/f{idx:03}");
        appine_kernel::write_file(&store_dir, &path, &data, 0o644, true, 0, 0).unwrap();
    }

    for (label, fast_svc) in [("fast_svc=1", "1"), ("fast_svc=0", "0")] {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .env("APPINE_NATIVE_EXEC", "1")
            .env("APPINE_NATIVE_FAST_SVC", fast_svc)
            .args(["--tier", "3", "--native-guest"])
            .arg(&helper_path)
            .args(["--rootfs"])
            .arg(&store_dir)
            .arg("/p9_guest")
            .output()
            .expect("run p9_guest");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label}: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert_eq!(stdout(&out), "phase9 ok\n", "{label}");
        assert!(
            !stderr(&out).contains("appine: internal error"),
            "{label}: stderr={}",
            stderr(&out)
        );
    }
}

#[test]
fn exit_code_is_propagated() {
    for (tier, out) in run("exit42", &[]) {
        assert_eq!(out.status.code(), Some(42), "tier {tier}");
    }
}

#[test]
fn fib_uses_stack_and_calls() {
    for (tier, out) in run("fib", &[]) {
        assert_eq!(stdout(&out), "fib(50) = 12586269025\n", "tier {tier}");
        assert_eq!(out.status.code(), Some(0), "tier {tier}: {}", stderr(&out));
    }
}

#[test]
fn argv_reaches_guest() {
    for (tier, out) in run("echo", &["hello", "appine", "world"]) {
        assert_eq!(stdout(&out), "hello appine world\n", "tier {tier}");
        assert_eq!(out.status.code(), Some(0), "tier {tier}: {}", stderr(&out));
    }
}

#[test]
fn unknown_syscall_returns_enosys() {
    for (tier, out) in run("enosys", &[]) {
        assert_eq!(out.status.code(), Some(0), "tier {tier}: {}", stderr(&out));
    }
}

#[test]
fn segfault_kills_guest() {
    for (tier, out) in run("segv", &[]) {
        assert_eq!(out.status.code(), Some(128 + 11), "tier {tier}");
        assert!(
            stderr(&out).contains("SIGSEGV"),
            "tier {tier}: {}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("addr=0x1000"),
            "tier {tier}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn undefined_instruction_kills_guest() {
    for (tier, out) in run("undef", &[]) {
        assert_eq!(out.status.code(), Some(128 + 4), "tier {tier}");
        assert!(
            stderr(&out).contains("SIGILL"),
            "tier {tier}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn threads_signals_and_fork() {
    // Mutexes, condition variables, atomics, thread-local storage, signals sent to a given thread,
    // the alternate signal stack, returning after fixing up a memory access fault, SA_RESTART, fork
    // in a multithreaded process, detached threads
    run_c_guest("threads");
}

#[test]
fn thread_churn_keeps_the_host_heap_intact() {
    // 4 processes, each with 4 threads that keep creating and joining short-lived threads for 5
    // seconds inside an empty rootfs: an exiting thread dropping any shared Rc (`CURRENT`, `Vfs`,
    // etc.) outside the BKL corrupts the host heap, and Appine exits with SIGABRT
    // (tests/guest/churn.c)
    run_guest_in_empty_rootfs("churn");
}

#[test]
fn sockets_polling_and_timers() {
    // AF_UNIX (socketpair, SCM_RIGHTS, SO_PEERCRED, abstract addresses), TCP/UDP loopback, netlink,
    // epoll/eventfd/select, setitimer; none of them needs outside network
    run_c_guest("net");
}

#[test]
fn net_regressions() {
    // Targeted regressions for kernel/net, kernel/netns, kernel/netlink, kernel/rawicmp and
    // kernel/nft fixes
    run_c_guest("net_regressions");
}

#[test]
fn bugs_kill_only_the_guest_process() {
    // A kernel-layer panic (on entering the kernel, while the BKL is released, in a no-BKL system
    // call, when a thread starts and exits, on the timer thread) or the engine making the host
    // fault (simulated with the test hooks of debug builds) ends only the guest process that hits
    // it, and everything else in the app keeps running
    if !cfg!(debug_assertions) {
        return;
    }
    let Some(program) = build_c_guest("bugs") else {
        return;
    };
    for &tier in tiers() {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier])
            .env("APPINE_TEST_HOOKS", "1")
            .env("APPINE_ON_BUG", "kill")
            .arg(&program)
            .output()
            .expect("failed to run appine-run");
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier {tier}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).ends_with("all ok\n"),
            "tier {tier}: {}",
            stdout(&out)
        );
        // 0xa991 is the test hook's syscall number
        for report in [
            "kernel panic in syscall 43409",
            "kernel panic in syscall 113 without the BKL",
            "host signal 11",
            "kernel panic while the thread was exiting",
            "kernel panic while starting the thread",
            "kernel panic in its timers",
        ] {
            assert!(
                stderr(&out).contains(report),
                "tier {tier}: {}",
                stderr(&out)
            );
        }
    }
}

#[test]
fn tcp_filters_refused_by_the_host() {
    if cfg!(debug_assertions) {
        run_c_guest_with("sockfilter", &[], true);
        run_c_guest_with("net_regressions", &["filtered-dnat"], true);
    }
}

#[test]
fn clock_jumps_wake_wall_clock_waiters() {
    // A jump of the host's wall clock (simulated with a test hook of debug builds): timerfds with
    // TFD_TIMER_CANCEL_ON_SET read ECANCELED, and waits on wall-clock deadlines look at them again
    // and still end on time
    if !cfg!(debug_assertions) {
        return;
    }
    let Some(program) = build_c_guest("clockjump") else {
        return;
    };
    for &tier in tiers() {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier])
            .env("APPINE_TEST_HOOKS", "1")
            .arg(&program)
            .output()
            .expect("failed to run appine-run");
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier {tier}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).ends_with("all ok\n"),
            "tier {tier}: {}",
            stdout(&out)
        );
    }
}

#[test]
fn host_calls_survive_kernel_bugs() {
    // A kernel-layer panic while the host calls a Machine method (simulated by a test hook): only
    // that call fails, a call on a console also hangs up that console, and the Machine stays usable
    // afterwards. A spawn whose thread cannot start fails without leaving its process or the
    // console's session behind
    use appine_kernel::errno::Errno;
    use appine_kernel::{ExitStatus, KillReason, Machine, MachineOptions, RunError, Stdio};
    use std::os::unix::ffi::OsStrExt;
    if !cfg!(debug_assertions) {
        return;
    }
    let Some(program) = build_c_guest("bugs") else {
        return;
    };
    // The kernel layer reads APPINE_ON_BUG only when it first hits a bug: rerun this test case in
    // a child process that has it and APPINE_TEST_HOOKS set
    if std::env::var_os("APPINE_TEST_HOOKS").is_none() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "host_calls_survive_kernel_bugs", "--nocapture"])
            .env("APPINE_TEST_HOOKS", "1")
            .env("APPINE_ON_BUG", "kill")
            .output()
            .expect("failed to rerun the test");
        assert!(
            out.status.success() && stdout(&out).contains("1 passed"),
            "{}{}",
            stdout(&out),
            stderr(&out)
        );
        return;
    }
    let hello = build_guest("hello");
    let path = |p: &Path| p.as_os_str().as_bytes().to_vec();
    let argv = |mode: &str| [b"bugs".to_vec(), mode.as_bytes().to_vec()];
    let read_all = |machine: &Machine, id: u32| {
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        let end = loop {
            match machine.read_console(id, &mut buf) {
                Ok(0) => break Ok(()),
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) => break Err(e),
            }
        };
        (String::from_utf8(out).unwrap(), end)
    };
    for &tier in machine_tiers() {
        let machine = Machine::start(&MachineOptions {
            tier,
            native_guest: None,
            rootfs: None,
            dbt_cache_dir: None,
            memory_limit: None,
            low_port_offset: None,
            always_map_low_ports: false,
            exception_trace: false,
        })
        .unwrap();
        // An error in spawn: spawn fails
        let pid = machine
            .spawn(
                &path(&program),
                &argv("host-call-then-exit"),
                &[],
                Stdio::Host,
            )
            .unwrap();
        assert_eq!(machine.wait(pid), ExitStatus::Exited(0), "{tier:?}");
        let r = machine.spawn(&path(&hello), &[b"hello".to_vec()], &[], Stdio::Host);
        assert!(matches!(r, Err(RunError::Internal)), "{tier:?}: {r:?}");
        // An error while reading the console: the console is hung up, and the session leader
        // receives SIGHUP
        let id = machine.open_console(24, 80).unwrap();
        let pid = machine
            .spawn(
                &path(&program),
                &argv("host-call-then-read"),
                &[],
                Stdio::Console(id),
            )
            .unwrap();
        assert_eq!(read_all(&machine, id).1, Err(Errno::EIO), "{tier:?}");
        assert!(
            matches!(machine.wait(pid), ExitStatus::Signaled { signal, .. } if signal.number() == 1),
            "{tier:?}"
        );
        assert_eq!(read_all(&machine, id).1, Err(Errno::ENOENT), "{tier:?}");
        // Same for the run-state reader when it is already parked before the hook fires
        let id = machine.open_console(24, 80).unwrap();
        let (pid, run_read) = std::thread::scope(|s| {
            let reader = s.spawn(|| {
                let mut buf = [0u8; 256];
                machine.read_console_run_state(id, &mut buf, None)
            });
            std::thread::sleep(std::time::Duration::from_millis(20));
            let pid = machine
                .spawn(
                    &path(&program),
                    &argv("host-call-then-read"),
                    &[],
                    Stdio::Console(id),
                )
                .unwrap();
            let res = reader.join().unwrap();
            (pid, res)
        });
        assert_eq!(run_read, Err(Errno::EIO), "{tier:?}");
        assert!(
            matches!(machine.wait(pid), ExitStatus::Signaled { signal, .. } if signal.number() == 1),
            "{tier:?}"
        );
        assert_eq!(
            machine.read_console_run_state(id, &mut [0u8; 16], None),
            Err(Errno::ENOENT),
            "{tier:?}"
        );
        // Usable as usual afterwards
        let id = machine.open_console(24, 80).unwrap();
        let pid = machine
            .spawn(&path(&hello), &[b"hello".to_vec()], &[], Stdio::Console(id))
            .unwrap();
        let (out, end) = read_all(&machine, id);
        assert_eq!(
            (out.as_str(), end),
            ("Hello from appine!\r\n", Ok(())),
            "{tier:?}"
        );
        assert_eq!(machine.wait(pid), ExitStatus::Exited(0), "{tier:?}");
        // A spawn whose host thread cannot be created fails with EAGAIN, and the console is free
        // for the next spawn (it used to stay EBUSY, held by a process that never ran)
        let pid = machine
            .spawn(
                &path(&program),
                &argv("thread-start-fails-then-exit"),
                &[],
                Stdio::Host,
            )
            .unwrap();
        assert_eq!(machine.wait(pid), ExitStatus::Exited(0), "{tier:?}");
        let id = machine.open_console(24, 80).unwrap();
        let hello_on =
            |id| machine.spawn(&path(&hello), &[b"hello".to_vec()], &[], Stdio::Console(id));
        let r = hello_on(id);
        assert!(
            matches!(&r, Err(RunError::Io(e)) if e.raw_os_error() == Some(Errno::EAGAIN.0)),
            "{tier:?}: {r:?}"
        );
        let pid = hello_on(id).unwrap();
        let (out, end) = read_all(&machine, id);
        assert_eq!(
            (out.as_str(), end),
            ("Hello from appine!\r\n", Ok(())),
            "{tier:?}"
        );
        assert_eq!(machine.wait(pid), ExitStatus::Exited(0), "{tier:?}");
        // A process killed for hitting a bug leaves a report for the app (take_kills): it carries
        // the console's number, and once taken it is gone
        assert!(machine.take_kills().is_empty(), "{tier:?}");
        let id = machine.open_console(24, 80).unwrap();
        let pid = machine
            .spawn(
                &path(&program),
                &[b"bugs".to_vec()],
                &[],
                Stdio::Console(id),
            )
            .unwrap();
        let (out, _) = read_all(&machine, id);
        assert!(out.ends_with("all ok\r\n"), "{tier:?}: {out}");
        assert_eq!(machine.wait(pid), ExitStatus::Exited(0), "{tier:?}");
        let kills = machine.take_kills();
        assert!(kills.len() >= 6, "{tier:?}: {kills:?}");
        for k in &kills {
            assert_eq!(
                (k.comm.as_str(), k.console),
                ("guest-bugs", Some(id)),
                "{tier:?}: {k:?}"
            );
            assert!(
                matches!(&k.reason, KillReason::Bug { report, .. } if report.contains(&format!("pid {}", k.pid))),
                "{tier:?}: {k:?}"
            );
        }
        // The report holds the panic's message and location (bug::install_panic_hook), not just
        // "panic in a syscall"
        assert!(
            kills.iter().any(|k| matches!(&k.reason, KillReason::Bug { report, .. } if report.contains(
                "kernel panic in syscall 43409: panic injected by the test hook at core/kernel/src/bug.rs:"
            ))),
            "{tier:?}: {kills:?}"
        );
        // The report carries the kernel log, as `dmesg` writes it: the report itself last, older
        // records before it (here the report of the previous bug); and the unimplemented paths
        // the guest reached (crate::stub), here the unknown prctl option it asked for twice
        let reports: Vec<(&str, &[String])> = kills
            .iter()
            .map(|k| match &k.reason {
                KillReason::Bug { report, log, stubs } => {
                    assert!(
                        stubs.contains(
                            &"prctl option 0x7fff0000: 2 calls, first by guest-bugs".into()
                        ),
                        "{tier:?}: {stubs:?}"
                    );
                    (report.as_str(), log.as_slice())
                }
                other => panic!("{tier:?}: {other:?}"),
            })
            .collect();
        for (i, (report, log)) in reports.iter().enumerate() {
            assert!(
                log.iter().all(|l| l.starts_with('[') && l.contains("] ")),
                "{tier:?}: {log:?}"
            );
            assert!(
                log.last()
                    .is_some_and(|l| l.ends_with(report.lines().last().unwrap())),
                "{tier:?}: {report} {log:?}"
            );
            if i > 0 {
                let before = reports[i - 1].0.lines().next().unwrap();
                assert!(
                    log.iter().any(|l| l.ends_with(before)),
                    "{tier:?}: {before} {log:?}"
                );
            }
        }
        assert!(machine.take_kills().is_empty(), "{tier:?}");
    }
}

#[test]
fn bkl_watchdog_reports_long_holds() {
    // A hold of the BKL longer than the watchdog's threshold (a test hook holds it for 2.5 s, the
    // threshold is 1 s) is reported on stderr while it lasts, naming the process, the syscall
    // (0xa991, the test hook's) and the host thread, and in the kernel log once it has ended. The
    // watchdog does not depend on the tier
    if !cfg!(debug_assertions) {
        return;
    }
    let Some(program) = build_c_guest("stall") else {
        return;
    };
    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .env("APPINE_TEST_HOOKS", "1")
        .env("APPINE_BKL_WATCHDOG", "1")
        .arg(&program)
        .output()
        .expect("failed to run appine-run");
    let (out, err) = (stdout(&out), stderr(&out));
    assert!(out.ends_with("all ok\n"), "{out}{err}");
    let report = err
        .lines()
        .find(|l| l.contains(" has held the BKL for "))
        .unwrap_or_else(|| panic!("no report on stderr: {err}"));
    assert!(
        report.starts_with("appine: pid ")
            && report.contains(" (guest-stall), thread ")
            && report.contains(" in syscall 43409 at guest pc 0x")
            && report.contains("(host thread guest-"),
        "{report}"
    );
    // As dmesg would show it: "<3>[    1.234567] appine: pid 2 (guest-stall), thread 2 held the
    // BKL for 2 s in syscall 43409 at guest pc 0x..."
    let record = out.lines().next().unwrap();
    assert!(
        record.starts_with("<3>[")
            && record.contains("] appine: pid ")
            && record.contains(" (guest-stall), thread ")
            && record.contains(" s in syscall 43409 at guest pc 0x"),
        "{record}"
    );
    // The same record on stderr
    let logged = record.split_once("] ").unwrap().1;
    assert!(err.lines().any(|l| l == logged), "{logged}\n{err}");
}

#[test]
fn bkl_watchdog_reports_a_hold_right_after_another() {
    // A second hold starts as soon as the first one ends, while the watchdog's record of the first
    // waits for the BKL: the watchdog goes on looking and reports the second hold too, and both
    // records reach the kernel log, in order
    if !cfg!(debug_assertions) {
        return;
    }
    let Some(program) = build_c_guest("stall") else {
        return;
    };
    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .env("APPINE_TEST_HOOKS", "1")
        .env("APPINE_BKL_WATCHDOG", "1")
        .arg(&program)
        .arg("twice")
        .output()
        .expect("failed to run appine-run");
    let (out, err) = (stdout(&out), stderr(&out));
    assert!(out.ends_with("all ok\n"), "{out}{err}");
    let reports: Vec<&str> = err
        .lines()
        .filter(|l| l.contains(" has held the BKL for "))
        .collect();
    assert_eq!(reports.len(), 2, "{err}");
    let thread = |l: &str| {
        l.split_once(", thread ")
            .unwrap()
            .1
            .split(' ')
            .next()
            .unwrap()
            .to_owned()
    };
    assert_ne!(thread(reports[0]), thread(reports[1]), "{err}");
    let records: Vec<&str> = out
        .lines()
        .filter(|l| l.contains(" held the BKL for "))
        .collect();
    assert_eq!(records.len(), 2, "{out}");
    assert_eq!(thread(records[0]), thread(reports[0]), "{out}{err}");
}

#[test]
fn bkl_stall_reaches_the_host() {
    // Machine::stall answers without the BKL while a hold goes on, then carries its kernel log
    // record once it ended
    use appine_kernel::{ExitStatus, Machine, MachineOptions, Stdio};
    use std::os::unix::ffi::OsStrExt;
    use std::time::{Duration, Instant};
    if !cfg!(debug_assertions) {
        return;
    }
    let Some(program) = build_c_guest("stall") else {
        return;
    };
    // The kernel reads APPINE_BKL_WATCHDOG when it starts: rerun this test case in a child process
    // that has it and APPINE_TEST_HOOKS set
    if std::env::var_os("APPINE_TEST_HOOKS").is_none() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "bkl_stall_reaches_the_host", "--nocapture"])
            .env("APPINE_TEST_HOOKS", "1")
            .env("APPINE_BKL_WATCHDOG", "1")
            .output()
            .expect("failed to rerun the test");
        assert!(
            out.status.success() && stdout(&out).contains("1 passed"),
            "{}{}",
            stdout(&out),
            stderr(&out)
        );
        return;
    }
    let machine = Machine::start(&MachineOptions::default()).unwrap();
    assert_eq!(machine.stall(), None);
    let pid = machine
        .spawn(
            program.as_os_str().as_bytes(),
            &[b"stall".to_vec(), b"hold".to_vec()],
            &[],
            Stdio::Host,
        )
        .unwrap();
    let wait_for = |what: &str, done: &dyn Fn(&appine_kernel::Stall) -> bool| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(s) = machine.stall().filter(|s| done(s)) {
                return s;
            }
            assert!(
                Instant::now() < deadline,
                "no {what}: {:?}",
                machine.stall()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let stall = wait_for("report", &|_| true);
    assert_eq!((stall.id, stall.ended.as_ref()), (1, None), "{stall:?}");
    assert!(
        stall.secs >= 1
            && stall
                .report
                .contains(&format!("pid {pid} (guest-stall), thread {pid} "))
            && stall.report.contains(" in syscall 43409 at guest pc 0x"),
        "{stall:?}"
    );
    assert_eq!(machine.wait(pid), ExitStatus::Exited(0));
    let stall = wait_for("end", &|s| s.ended.is_some());
    assert!(
        stall.id == 1
            && stall.secs >= 1
            && stall.ended.as_ref().unwrap().contains(&format!(
                "pid {pid} (guest-stall), thread {pid} held the BKL for {} s in syscall 43409",
                stall.secs
            )),
        "{stall:?}"
    );
}

#[test]
fn memory_limit_and_thread_limits() {
    // RLIMIT_NPROC's default value and checks (root is not limited by it), and over the app's
    // memory limit the guest process using the most is killed
    let Some(program) = build_c_guest("limits") else {
        return;
    };
    for &tier in tiers() {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier, "--memory-limit", "256M"])
            .arg(&program)
            .output()
            .expect("failed to run appine-run");
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier {tier}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).ends_with("all ok\n"),
            "tier {tier}: {}",
            stdout(&out)
        );
        assert!(
            stderr(&out).contains("out of memory: killed process"),
            "tier {tier}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn main_stack_grows_up_to_rlimit_stack() {
    // Page faults, syscall buffers and signal frames all make the main thread's stack grow, its
    // size limited by the current value of RLIMIT_STACK; beyond that a page fault gets SIGSEGV and
    // a kernel access gets EFAULT
    let Some(program) = build_c_guest("stack") else {
        return;
    };
    for &tier in tiers() {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier])
            .arg(&program)
            .output()
            .expect("failed to run appine-run");
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier {tier}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).ends_with("all ok\n"),
            "tier {tier}: {}",
            stdout(&out)
        );
    }
}

#[test]
fn shootdowns_wait_only_for_threads_they_kicked() {
    // tests/guest/cowspin.c: a parent taking back pages it lent its child shoots down the child's
    // address space while the child's threads spin in guest code or wait for the BKL. Waiting for
    // a spinner that was not kicked deadlocked the kernel, so a run is given 60 s
    use std::process::Stdio;
    use std::time::{Duration, Instant};
    let Some(program) = build_c_guest("cowspin") else {
        return;
    };
    for &tier in tiers() {
        let mut child = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier])
            .arg(&program)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to run appine-run");
        let deadline = Instant::now() + Duration::from_secs(60);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let out = child.wait_with_output().unwrap();
                panic!("tier {tier}: still running after 60 s\n{}", stderr(&out));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(stdout(&out), "done\n", "tier {tier}: {}", stderr(&out));
    }
}

#[test]
fn mprotect_never_makes_copy_on_write_pages_writable() {
    // tests/guest/cowprot.c: after fork one process keeps giving the pages it lent or borrowed
    // read-write permission while its other thread wakes from short sleeps (so no shootdown kicks
    // it) and writes them; the other process must never see those writes
    let Some(program) = build_c_guest("cowprot") else {
        return;
    };
    for &tier in tiers() {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier])
            .arg(&program)
            .output()
            .expect("failed to run appine-run");
        assert_eq!(stdout(&out), "done\n", "tier {tier}: {}", stderr(&out));
    }
}

#[test]
fn ipc_timers_credentials_and_scheduling() {
    // System V message queues, semaphores (SEM_UNDO) and shared memory across fork, POSIX timers
    // (overrun counts, SIGEV_THREAD, CPU clocks), clocks (no-BKL and locked ones agree), mremap,
    // credential rules after dropping privileges, affinity and real-time policies, RLIMIT_NOFILE,
    // ptrace single-stepping, syscall stops and process_vm_readv
    let Some(program) = build_c_guest("posix") else {
        return;
    };
    for &tier in tiers() {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier])
            .arg(&program)
            .output()
            .expect("failed to run appine-run");
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier {tier}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).ends_with("all ok\n"),
            "tier {tier}: {}",
            stdout(&out)
        );
    }
}

#[test]
fn self_modifying_code() {
    // Rewriting code as a JIT does: the same page rewritten again and again, W^X mprotect, a dual
    // memfd mapping, rewriting while another thread is running it, and cache maintenance on
    // unmapped addresses
    let Some(program) = build_c_guest("jit") else {
        return;
    };
    for &tier in tiers() {
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier])
            .arg(&program)
            .output()
            .expect("failed to run appine-run");
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier {tier}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).ends_with("all ok\n"),
            "tier {tier}: {}",
            stdout(&out)
        );
    }
}

#[test]
fn readv_on_host_stdin_returns_what_has_arrived() {
    // tests/guest/stdinreadv.c: with stdin a host pipe, a readv whose first iovec the input just
    // fills returns those bytes instead of waiting to fill the second, so a program can answer
    // before the host sends more (it used to wait for more input, and here the host waits for the
    // answer first, so it never came); input spread over both iovecs comes in one readv. A run
    // is given 20 s per answer
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::Duration;
    let Some(program) = build_c_guest("stdinreadv") else {
        return;
    };
    for &tier in tiers() {
        let mut child = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier, "--no-pty"])
            .arg(&program)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to run appine-run");
        let (lines, answers) = mpsc::channel();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let _ = lines.send(line.unwrap());
            }
        });
        let mut stdin = child.stdin.take().unwrap();
        let mut answer = |what: &str| match answers.recv_timeout(Duration::from_secs(20)) {
            Ok(line) => line,
            Err(_) => {
                let _ = child.kill();
                panic!("tier {tier}: no answer after {what} within 20 s");
            }
        };
        stdin.write_all(b"12345678").unwrap();
        assert_eq!(answer("8 bytes"), "got 8: 12345678|", "tier {tier}");
        stdin.write_all(b"ABCDEFGHIJ").unwrap();
        assert_eq!(answer("10 bytes"), "got 10: ABCDEFGH|IJ", "tier {tier}");
        drop(stdin);
        assert_eq!(answer("the end of input"), "got 0: |", "tier {tier}");
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "tier {tier}: {}", stderr(&out));
    }
}

#[test]
fn host_stdio_positional_io_and_interruptible_writes() {
    use std::fs::OpenOptions;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let Some(program) = build_c_guest("hoststdio") else {
        return;
    };
    for &tier in tiers() {
        // 1. Regular host files on stdin and stdout support pread/pwrite/preadv/pwritev.
        let (_, in_path) = output(&format!("hoststdio-in-t{tier}"));
        let (_, out_path) = output(&format!("hoststdio-out-t{tier}"));
        std::fs::write(&in_path, b"hello world!").unwrap();
        std::fs::write(&out_path, b"____________").unwrap();
        let stdin_file = OpenOptions::new().read(true).open(&in_path).unwrap();
        let stdout_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&out_path)
            .unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier, "--no-pty"])
            .arg(&program)
            .arg("regular")
            .stdin(Stdio::from(stdin_file))
            .stdout(Stdio::from(stdout_file))
            .output()
            .expect("failed to run appine-run");
        assert_eq!(out.status.code(), Some(0), "tier {tier}: {}", stderr(&out));
        assert_eq!(
            std::fs::read(&out_path).unwrap(),
            b"HELLO WORLD_",
            "tier {tier}: host regular stdout pwrite/pwritev contents"
        );
        let _ = std::fs::remove_file(&in_path);
        let _ = std::fs::remove_file(&out_path);

        // 2. Host pipes reject pread/pwrite with ESPIPE, honour O_NONBLOCK, and allow SIGALRM to
        // interrupt a blocked write when the host pipe is full.
        let mut child = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--tier", tier, "--no-pty"])
            .arg(&program)
            .arg("pipe-intr")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn appine-run");
        // Keep the pipe read end open without reading so stdout fills and blocks the guest write.
        let _stdout_keepalive = child.stdout.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                panic!("tier {tier}: blocked host pipe write was not interrupted by SIGALRM");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        drop(_stdout_keepalive);
        let out = child.wait_with_output().unwrap();
        assert_eq!(status.code(), Some(0), "tier {tier}: {}", stderr(&out));
    }
}

#[test]
fn deleted_held_file_releases_share_on_close() {
    let Some(program) = build_c_guest("hoststdio") else {
        return;
    };
    let bytes = std::fs::read(&program).unwrap();
    let (_, empty_dir) = output("share-release-empty");
    let (_, tar_path) = output("share-release-empty.tar.gz");
    let _ = std::fs::remove_dir_all(&empty_dir);
    let _ = std::fs::remove_file(&tar_path);
    std::fs::create_dir_all(&empty_dir).unwrap();
    let tar = Command::new("tar")
        .args(["-czf"])
        .arg(&tar_path)
        .args(["-C"])
        .arg(&empty_dir)
        .arg(".")
        .status()
        .expect("tar failed");
    assert!(tar.success());

    for &tier in tiers() {
        let (_, store) = output(&format!("share-release-store-t{tier}"));
        let _ = std::fs::remove_dir_all(&store);
        appine_kernel::import_rootfs(&store, &tar_path).unwrap();
        appine_kernel::write_file(&store, "/hoststdio", &bytes, 0o755, true, 0, 0).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--rootfs"])
            .arg(&store)
            .args(["--tier", tier, "/hoststdio", "share-release"])
            .output()
            .expect("failed to run appine-run");
        assert_eq!(out.status.code(), Some(0), "tier {tier}: {}", stderr(&out));
        // Only the program binary and the single shared object (reused in place by /tmp/share_b)
        // should exist in `objects/`; without releasing the deleted open sharer on close, writing
        // /tmp/share_b would have copied into a third object.
        let objects: Vec<_> = std::fs::read_dir(store.join("objects"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            objects.len(),
            2,
            "tier {tier}: expected 2 objects (binary + in-place settled share_b), got {objects:?}"
        );
        let _ = std::fs::remove_dir_all(&store);
    }
    let _ = std::fs::remove_dir_all(&empty_dir);
    let _ = std::fs::remove_file(&tar_path);
}

#[test]
fn missing_program_exits_127() {
    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .arg("/nonexistent/program")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(127));
}

fn run_c_guest(name: &str) {
    run_c_guest_with(name, &[], false);
}

fn run_c_guest_with(name: &str, args: &[&str], test_hooks: bool) {
    let Some(program) = build_c_guest(name) else {
        return;
    };
    for &tier in tiers() {
        let mut run = Command::new(env!("CARGO_BIN_EXE_appine-run"));
        if test_hooks {
            run.env("APPINE_TEST_HOOKS", "1");
        }
        let out = run
            .args(["--tier", tier])
            .arg(&program)
            .args(args)
            .output()
            .expect("failed to run appine-run");
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier {tier}: {}{}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).ends_with("all ok\n"),
            "tier {tier}: {}",
            stdout(&out)
        );
        assert!(
            !stderr(&out).contains("appine: internal error"),
            "tier {tier}: unexpected internal error in stderr: {}",
            stderr(&out)
        );
    }
}

fn run_guest_in_empty_rootfs(name: &str) {
    let Some(program) = build_c_guest(name) else {
        return;
    };
    let bytes = std::fs::read(&program).unwrap();
    let (_, empty_dir) = output(&format!("{name}-empty"));
    let (_, tar_path) = output(&format!("{name}-empty.tar.gz"));
    let _cleanup = TempPaths(vec![empty_dir.clone(), tar_path.clone()]);
    create_empty_rootfs_tar(&empty_dir, &tar_path);
    let guest_path = format!("/{name}");
    for &tier in tiers() {
        let (_, store) = output(&format!("{name}-store-t{tier}"));
        let _ = std::fs::remove_dir_all(&store);
        appine_kernel::import_rootfs(&store, &tar_path).unwrap();
        appine_kernel::write_file(&store, &guest_path, &bytes, 0o755, true, 0, 0).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
            .args(["--rootfs"])
            .arg(&store)
            .args(["--tier", tier, &guest_path])
            .output()
            .expect("failed to run appine-run");
        let _ = std::fs::remove_dir_all(&store);
        assert_eq!(
            out.status.code(),
            Some(0),
            "tier {tier}: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            stdout(&out).ends_with("all ok\n"),
            "tier {tier}: stdout={} stderr={}",
            stdout(&out),
            stderr(&out)
        );
        assert!(
            !stderr(&out).contains("appine: internal error"),
            "tier {tier}: unexpected internal error in stderr: {}",
            stderr(&out)
        );
    }
}

#[test]
fn stability_regressions() {
    run_guest_in_empty_rootfs("stability");
}

#[test]
fn isolation_regressions() {
    run_guest_in_empty_rootfs("isolation");
}

#[test]
fn fs_mm_regressions() {
    run_guest_in_empty_rootfs("fs_mm");
}

#[test]
fn ipc_poll_unix_regressions() {
    run_guest_in_empty_rootfs("ipc_poll_unix");
}

#[test]
fn poll_opt_regressions() {
    run_guest_in_empty_rootfs("poll_opt");
}

#[test]
fn sig_ptrace_tty_regressions() {
    run_guest_in_empty_rootfs("sig_ptrace_tty");
}

#[test]
fn sig_ptrace_tty_console_write_after_end() {
    use appine_kernel::errno::Errno;
    use appine_kernel::{ExitStatus, Machine, MachineOptions, Stdio};
    use std::os::unix::ffi::OsStrExt;

    let hello = build_guest("hello");
    let path = hello.as_os_str().as_bytes().to_vec();
    for &tier in machine_tiers() {
        let machine = Machine::start(&MachineOptions {
            tier,
            native_guest: None,
            rootfs: None,
            dbt_cache_dir: None,
            memory_limit: None,
            low_port_offset: None,
            always_map_low_ports: false,
            exception_trace: false,
        })
        .unwrap();
        let id = machine.open_console(24, 80).unwrap();
        let pid = machine
            .spawn(&path, &[b"hello".to_vec()], &[], Stdio::Console(id))
            .unwrap();
        assert_eq!(machine.wait(pid), ExitStatus::Exited(0), "{tier:?}");

        // Drain all output until EOF (0).
        let mut buf = [0u8; 256];
        while machine.read_console(id, &mut buf).unwrap() > 0 {}

        // Writing after the console session ended must fail with EIO and produce no echoes.
        assert_eq!(
            machine.write_console(id, b"late input\n"),
            Err(Errno::EIO),
            "{tier:?}"
        );
        assert_eq!(machine.read_console(id, &mut buf), Ok(0), "{tier:?}");
    }
}

#[test]
fn fs_io_regressions() {
    run_guest_in_empty_rootfs("fs_io_regressions");
}

#[test]
fn mm_mount_pseudo_regressions() {
    run_guest_in_empty_rootfs("mm_mount_pseudo");
}

#[test]
fn mount_proc_sys_regressions() {
    run_guest_in_empty_rootfs("mount_proc_sys");
}

#[test]
fn new_mount_api_no_lift_and_nsfs_pinning() {
    run_guest_in_empty_rootfs("mount_api");
}

#[test]
fn exec_runs_post_syscall_sweeps() {
    run_guest_in_empty_rootfs("exec_sweep");
}

#[test]
fn mm_gap_semantics_and_shared_futex_maps() {
    run_guest_in_empty_rootfs("mm_fixes");
}

#[test]
fn netlink_resumable_and_nft_setelem_dumps() {
    run_c_guest("netlink_dump");
}

#[test]
fn netns_same_port_bind_conflicts_and_routing() {
    run_guest_in_empty_rootfs("netns_bind");
}

#[test]
fn oom_victim_reaping_and_vfork_safety() {
    run_guest_in_empty_rootfs("oom_reap");
}

#[test]
fn overlay_origin_remount() {
    run_guest_in_empty_rootfs("overlay_origin");
}

#[test]
fn overlay_node_eviction_and_mmap_copy_up() {
    run_guest_in_empty_rootfs("overlay_fixes");
}

#[test]
fn ptrace_and_process_vm_cold_fuse_pages() {
    run_guest_in_empty_rootfs("ptrace_fuse");
}

#[test]
fn fuse_mm_writeback_unix_lookup_and_prefault() {
    run_guest_in_empty_rootfs("fuse_mm_fixes");
}

#[test]
fn store_relatime_semantics_and_multichunk_reads() {
    run_guest_in_empty_rootfs("store_relatime");
}

#[test]
fn doomed_elf_fails_to_spawn() {
    // Minimal 64-bit aarch64 ET_EXEC whose PT_LOAD has p_offset != p_vaddr (mod page),
    // which loader::load marks as Image::doomed.
    let mut elf = vec![0u8; 128];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&0x400078u64.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    // PT_LOAD at offset 64: p_offset = 1, p_vaddr = 0x400000 (misaligned within page -> doomed)
    elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[72..80].copy_from_slice(&1u64.to_le_bytes()); // p_offset
    elf[80..88].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
    elf[96..104].copy_from_slice(&16u64.to_le_bytes()); // p_filesz
    elf[104..112].copy_from_slice(&16u64.to_le_bytes()); // p_memsz
    elf[112..120].copy_from_slice(&4096u64.to_le_bytes()); // p_align

    let (_, path) = output("doomed-elf");
    std::fs::write(&path, &elf).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
        .arg(&path)
        .output()
        .expect("failed to run appine-run");
    let _ = std::fs::remove_file(&path);
    assert_eq!(
        out.status.code(),
        Some(126),
        "doomed ELF must fail load instead of launching at pc 0: stderr={}",
        stderr(&out)
    );
}

/// Runs a guest program once under each tier, returning (tier, output).
fn run(name: &str, args: &[&str]) -> Vec<(&'static str, Output)> {
    let program = build_guest(name);
    tiers()
        .iter()
        .map(|&tier| {
            let out = Command::new(env!("CARGO_BIN_EXE_appine-run"))
                .args(["--tier", tier])
                .arg(&program)
                .args(args)
                .output()
                .expect("failed to run appine-run");
            (tier, out)
        })
        .collect()
}

fn find_c_compiler() -> Option<String> {
    let mut candidates = Vec::new();
    if let Ok(cc) = std::env::var("CC")
        && !cc.is_empty()
    {
        candidates.push(cc);
    }
    candidates.push("cc".into());
    candidates.push("clang".into());
    candidates.into_iter().find(|cc| {
        Command::new(cc)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

fn build_guest(name: &str) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/guest")
        .join(format!("{name}.S"));
    let (out, tmp) = output(name);
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let status = Command::new(&cc)
        .args([
            "-nostdlib",
            "-static",
            "-no-pie",
            "-Wl,--build-id=none",
            "-o",
        ])
        .arg(&tmp)
        .arg(&src)
        .status()
        .unwrap_or_else(|e| panic!("failed to run {cc}: {e}"));
    assert!(status.success(), "assembling {} failed", src.display());
    std::fs::rename(&tmp, &out).unwrap();
    out
}

/// Builds tests/guest/<name>.c statically with musl-gcc; returns None without musl-gcc.
fn build_c_guest(name: &str) -> Option<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/guest")
        .join(format!("{name}.c"));
    let (out, tmp) = output(name);
    let status = Command::new("musl-gcc")
        .args([
            "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-o",
        ])
        .arg(&tmp)
        .arg(&src)
        .status();
    let Ok(status) = status else {
        assert!(
            std::env::var_os("APPINE_REQUIRE_MUSL").is_none_or(|v| v != "1"),
            "musl-gcc not found; install musl-tools"
        );
        eprintln!("skipping {name}: musl-gcc not found");
        return None;
    };
    assert!(status.success(), "compiling {} failed", src.display());
    std::fs::rename(&tmp, &out).unwrap();
    Some(out)
}

/// The path of a built guest program, and the temporary file written while building it: several
/// test cases may build the same program at once; each writes its own and then renames it into
/// place, so that none runs a file another one has half written.
fn output(name: &str) -> (PathBuf, PathBuf) {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let tmp = dir.join(format!("guest-{name}.{}.{n}", std::process::id()));
    (dir.join(format!("guest-{name}")), tmp)
}

fn stdout(out: &Output) -> &str {
    std::str::from_utf8(&out.stdout).unwrap()
}

fn stderr(out: &Output) -> &str {
    std::str::from_utf8(&out.stderr).unwrap()
}
