//! M2 performance probe: runs the benchmark programs natively, under Tier 0, Tier 1,
//! (on 4 KiB-page hosts) Tier 2, and (when `libappine_native_guest.so` is available) Tier 3
//! (`APPINE_NATIVE_EXEC=1`), and compares the times (design doc §14).
//!
//! ```text
//! cargo build --release -p appine-run -p appine-bench
//! scripts/build-native-guest
//! target/release/appine-bench [--runs N] [--quick] [--skip-tier0] [--skip-tier2] [--skip-tier3] [--native-guest PATH] [--only NAME] [--stats]
//! ```
//!
//! Needs a Linux aarch64 host: the benchmark programs must run natively. Each way takes the
//! shortest time of several runs, and the output of every tier must be identical byte for byte.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use appine_bench::{PROGRAMS, Program, build, host_cpu};

const USAGE: &str = "usage: appine-bench [--runs N] [--quick] [--skip-tier0] [--skip-tier2] [--skip-tier3] [--native-guest PATH] [--only NAME] [--stats]";

struct Options {
    runs: usize,
    quick: bool,
    skip_tier0: bool,
    skip_tier2: bool,
    skip_tier3: bool,
    native_guest: Option<PathBuf>,
    only: Option<String>,
    stats: bool,
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn tier2_supported() -> bool {
    unsafe extern "C" {
        fn getpagesize() -> i32;
    }
    // SAFETY: `getpagesize()` has no preconditions and returns the host page size in bytes.
    unsafe { getpagesize() == 4096 }
}

#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
fn tier2_supported() -> bool {
    false
}

fn main() -> ExitCode {
    let o = match parse_options() {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    if !cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        eprintln!("appine-bench: needs a Linux aarch64 host");
        return ExitCode::from(2);
    }
    let exe_dir: PathBuf = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_default();
    let appine_run = exe_dir.join("appine-run");
    if !appine_run.exists() {
        eprintln!(
            "appine-bench: {} not found; build it first:\n  cargo build --release -p appine-run -p appine-bench",
            appine_run.display()
        );
        return ExitCode::from(2);
    }
    let out_dir = exe_dir.join("bench-programs");
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("appine-bench: {}: {e}", out_dir.display());
        return ExitCode::FAILURE;
    }

    let run_tier2 = !o.skip_tier2 && tier2_supported();
    let native_guest = match resolve_native_guest(&exe_dir, &o) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("appine-bench: {msg}");
            return ExitCode::from(2);
        }
    };
    println!("host: {}", host_cpu());
    println!(
        "{:<8} {:<38} {:>9} {:>18} {:>16} {:>16} {:>16}",
        "program", "workload", "native", "tier 0", "tier 1", "tier 2", "tier 3"
    );
    let (mut log0, mut log1, mut log2, mut log3) = (0.0f64, 0.0f64, 0.0f64, 0.0f64);
    let (mut n0, mut n1, mut n2, mut n3) = (0, 0, 0, 0);
    for program in PROGRAMS {
        if o.only.as_deref().is_some_and(|n| n != program.name) {
            continue;
        }
        let result = build(program, &out_dir).and_then(|exe| {
            run_program(
                program,
                &exe,
                &appine_run,
                &o,
                run_tier2,
                native_guest.as_deref(),
            )
        });
        let (native, tier0, tier1, tier2, tier3) = match result {
            Ok(r) => r,
            Err(msg) => {
                eprintln!("appine-bench: {msg}");
                return ExitCode::FAILURE;
            }
        };
        let ratio = |t: Duration| t.as_secs_f64() / native.as_secs_f64();
        let t0 = match tier0 {
            Some(t) => {
                log0 += ratio(t).ln();
                n0 += 1;
                format!("{:.2}s ({:.1}x)", t.as_secs_f64(), ratio(t))
            }
            None => "-".into(),
        };
        log1 += ratio(tier1).ln();
        n1 += 1;
        let t2 = match tier2 {
            Some(t) => {
                log2 += ratio(t).ln();
                n2 += 1;
                format!("{:.3}s ({:.2}x)", t.as_secs_f64(), ratio(t))
            }
            None => "-".into(),
        };
        let t3 = match tier3 {
            Some(t) => {
                log3 += ratio(t).ln();
                n3 += 1;
                format!("{:.3}s ({:.2}x)", t.as_secs_f64(), ratio(t))
            }
            None => "-".into(),
        };
        println!(
            "{:<8} {:<38} {:>8.3}s {:>18} {:>16} {:>16} {:>16}",
            program.name,
            program.workload,
            native.as_secs_f64(),
            t0,
            format!("{:.3}s ({:.2}x)", tier1.as_secs_f64(), ratio(tier1)),
            t2,
            t3
        );
    }
    let geomean = |sum: f64, n: i32| {
        if n == 0 {
            "-".to_string()
        } else {
            format!("{:.2}x", (sum / n as f64).exp())
        }
    };
    println!(
        "{:<8} {:<38} {:>9} {:>18} {:>16} {:>16} {:>16}",
        "geomean",
        "",
        "",
        geomean(log0, n0),
        geomean(log1, n1),
        geomean(log2, n2),
        geomean(log3, n3)
    );
    ExitCode::SUCCESS
}

fn resolve_native_guest(exe_dir: &Path, o: &Options) -> Result<Option<PathBuf>, String> {
    if o.skip_tier3 {
        return Ok(None);
    }
    if let Some(path) = &o.native_guest {
        if path.is_file() {
            return Ok(Some(path.clone()));
        }
        return Err(format!("--native-guest {} not found", path.display()));
    }
    if let Some(env_path) = std::env::var_os("APPINE_NATIVE_GUEST").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(env_path);
        if path.is_file() {
            return Ok(Some(path));
        }
        return Err(format!("APPINE_NATIVE_GUEST {} not found", path.display()));
    }
    let sibling = exe_dir.join("libappine_native_guest.so");
    if sibling.is_file() {
        return Ok(Some(sibling));
    }
    eprintln!(
        "appine-bench: skipping tier 3 ({} not found; build with scripts/build-native-guest)",
        sibling.display()
    );
    Ok(None)
}

fn parse_options() -> Result<Options, String> {
    let mut o = Options {
        runs: 5,
        quick: false,
        skip_tier0: false,
        skip_tier2: false,
        skip_tier3: false,
        native_guest: None,
        only: None,
        stats: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--runs" => {
                o.runs = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|&n| n > 0)
                    .ok_or("--runs expects a positive number")?;
            }
            "--quick" => o.quick = true,
            "--skip-tier0" => o.skip_tier0 = true,
            "--skip-tier2" => o.skip_tier2 = true,
            "--skip-tier3" => o.skip_tier3 = true,
            "--native-guest" => {
                let path = args
                    .next()
                    .filter(|v| !v.is_empty())
                    .ok_or("--native-guest expects a path")?;
                o.native_guest = Some(PathBuf::from(path));
            }
            "--stats" => o.stats = true,
            "--only" => {
                let name = args.next().ok_or("--only expects a program name")?;
                if !PROGRAMS.iter().any(|p| p.name == name) {
                    return Err(format!("unknown program `{name}`"));
                }
                o.only = Some(name);
            }
            _ => return Err(USAGE.into()),
        }
    }
    Ok(o)
}

type ProgramTimings = (
    Duration,
    Option<Duration>,
    Duration,
    Option<Duration>,
    Option<Duration>,
);

fn run_program(
    program: &Program,
    exe: &Path,
    appine_run: &Path,
    o: &Options,
    run_tier2: bool,
    native_guest: Option<&Path>,
) -> Result<ProgramTimings, String> {
    let rounds = if o.quick {
        (program.rounds / 20).max(1)
    } else {
        program.rounds
    }
    .to_string();
    let (native, expected) = measure(&os(&[&exe, &rounds]), o.runs)?;
    let tier0 = if o.skip_tier0 {
        None
    } else {
        let (t, out) = measure(&os(&[&appine_run, &"--tier", &"0", &exe, &rounds]), 1)?;
        if out != expected {
            return Err(format!(
                "{}: tier 0 output differs from native",
                program.name
            ));
        }
        Some(t)
    };
    let (tier1, out) = measure(&os(&[&appine_run, &"--tier", &"1", &exe, &rounds]), o.runs)?;
    if out != expected {
        return Err(format!(
            "{}: tier 1 output differs from native",
            program.name
        ));
    }
    let tier2 = if run_tier2 {
        let (t, out) = measure(&os(&[&appine_run, &"--tier", &"2", &exe, &rounds]), o.runs)?;
        if out != expected {
            return Err(format!(
                "{}: tier 2 output differs from native",
                program.name
            ));
        }
        Some(t)
    } else {
        None
    };
    let tier3 = if let Some(helper) = native_guest {
        let (t, out) = measure(
            &os(&[
                &appine_run,
                &"--tier",
                &"3",
                &"--native-guest",
                &helper,
                &"--env",
                &"APPINE_NATIVE_EXEC=1",
                &exe,
                &rounds,
            ]),
            o.runs,
        )?;
        if out != expected {
            return Err(format!(
                "{}: tier 3 output differs from native",
                program.name
            ));
        }
        Some(t)
    } else {
        None
    };
    if o.stats {
        for tier in if run_tier2 {
            &["1", "2"][..]
        } else {
            &["1"][..]
        } {
            let out = Command::new(appine_run)
                .args(["--tier", tier, "--stats"])
                .arg(exe)
                .arg(&rounds)
                .output()
                .map_err(|e| e.to_string())?;
            eprint!("{}", String::from_utf8_lossy(&out.stderr));
        }
        if let Some(helper) = native_guest {
            let out = Command::new(appine_run)
                .args(["--tier", "3", "--native-guest"])
                .arg(helper)
                .args(["--env", "APPINE_NATIVE_EXEC=1", "--stats"])
                .arg(exe)
                .arg(&rounds)
                .output()
                .map_err(|e| e.to_string())?;
            eprint!("{}", String::from_utf8_lossy(&out.stderr));
        }
    }
    Ok((native, tier0, tier1, tier2, tier3))
}

/// Runs `runs` times and returns the shortest time and the standard output; every run must succeed
/// with the same output.
fn measure(cmd: &[OsString], runs: usize) -> Result<(Duration, Vec<u8>), String> {
    let mut best = Duration::MAX;
    let mut first: Option<Vec<u8>> = None;
    for _ in 0..runs {
        let start = Instant::now();
        let out = Command::new(&cmd[0])
            .args(&cmd[1..])
            .output()
            .map_err(|e| format!("failed to run {:?}: {e}", cmd[0]))?;
        let elapsed = start.elapsed();
        if !out.status.success() {
            return Err(format!(
                "{:?} failed ({}):\n{}{}",
                cmd,
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        match &first {
            Some(f) if *f != out.stdout => {
                return Err(format!("{cmd:?}: output changed between runs"));
            }
            Some(_) => {}
            None => first = Some(out.stdout),
        }
        best = best.min(elapsed);
    }
    Ok((best, first.unwrap_or_default()))
}

fn os(args: &[&dyn AsRef<std::ffi::OsStr>]) -> Vec<OsString> {
    args.iter().map(|a| a.as_ref().to_owned()).collect()
}
