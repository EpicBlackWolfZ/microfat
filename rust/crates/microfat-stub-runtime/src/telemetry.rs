//! Diagnostic and fail-closed error reporting (`MICROFAT_DEBUG` / `MICROFAT_LOG=json`).

use alloc::vec::Vec;
use core::cmp;
use core::sync::atomic::{AtomicBool, Ordering};

use microfat_stub_core::microarch::{highest_arm64_level_str, HostCaps};
use microfat_stub_core::policy::{
    encode_hex_sha256, format_u64_decimal, resolve_diag_mode_from, DiagMode,
};

use crate::cgroup_linux::CgroupLimits;
use crate::env::{env_val_of, format_quota_2dec};
use crate::extract::DispatchVariant;
use crate::io::{getenv_bytes, write_stderr};

#[inline]
pub fn resolve_diag_mode() -> DiagMode {
    resolve_diag_mode_from(
        getenv_bytes(b"MICROFAT_DEBUG\0"),
        getenv_bytes(b"MICROFAT_LOG\0"),
    )
}

pub fn monotonic_ns() -> u64 {
    // SAFETY: `libc::timespec` is POD initialized by `clock_gettime`.
    let mut ts: libc::timespec = unsafe { core::mem::zeroed() };
    // SAFETY: `CLOCK_MONOTONIC` writes into valid stack `ts`.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return 0;
    }
    (ts.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.max(0) as u64)
}

pub fn realtime_ns() -> i64 {
    // SAFETY: `libc::timespec` is POD initialized by `clock_gettime`.
    let mut ts: libc::timespec = unsafe { core::mem::zeroed() };
    // SAFETY: `CLOCK_REALTIME` writes into valid stack `ts`.
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) } != 0 {
        return 1;
    }
    let ns = (ts.tv_sec.max(0) as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.max(0) as i64);
    if ns <= 0 {
        1
    } else {
        ns
    }
}

pub fn push_json_escaped(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0x0f) as usize]);
            }
            _ => out.push(b),
        }
    }
}

pub fn fatal_privilege(detail: &str) -> ! {
    write_stderr(b"[microfat] error: privilege-bearing launcher execution is unsupported: ");
    write_stderr(detail.as_bytes());
    write_stderr(b"\n");
    // SAFETY: terminates process immediately with exit status 1.
    unsafe { libc::_exit(1) }
}

pub fn errno_name(errno: i32) -> Option<&'static str> {
    match errno {
        libc::EPERM => Some("EPERM"),
        libc::ENOENT => Some("ENOENT"),
        libc::EIO => Some("EIO"),
        libc::EACCES => Some("EACCES"),
        libc::EEXIST => Some("EEXIST"),
        libc::ENOTDIR => Some("ENOTDIR"),
        libc::EINVAL => Some("EINVAL"),
        libc::EMFILE => Some("EMFILE"),
        libc::ENFILE => Some("ENFILE"),
        libc::ENOSPC => Some("ENOSPC"),
        libc::EROFS => Some("EROFS"),
        libc::ETXTBSY => Some("ETXTBSY"),
        libc::ENOMEM => Some("ENOMEM"),
        libc::ENOEXEC => Some("ENOEXEC"),
        libc::ENOSYS => Some("ENOSYS"),
        libc::ELOOP => Some("ELOOP"),
        libc::EDQUOT => Some("EDQUOT"),
        libc::EFBIG => Some("EFBIG"),
        libc::EOVERFLOW => Some("EOVERFLOW"),
        libc::E2BIG => Some("E2BIG"),
        _ => None,
    }
}

pub fn errno_description(errno: i32) -> &'static str {
    match errno {
        libc::ENOENT => "no such file or directory (ENOENT)",
        libc::EACCES => "permission denied (EACCES)",
        libc::EPERM => "operation not permitted (EPERM)",
        libc::ENOEXEC => "exec format error (ENOEXEC)",
        libc::ETXTBSY => "text file busy (ETXTBSY)",
        libc::ENOMEM => "out of memory (ENOMEM)",
        libc::ENOSYS => "function not implemented (ENOSYS)",
        libc::EINVAL => "invalid argument (EINVAL)",
        libc::ENOSPC => "no space left on device (ENOSPC)",
        libc::EROFS => "read-only file system (EROFS)",
        libc::EMFILE => "too many open files (EMFILE)",
        libc::ENFILE => "file table overflow (ENFILE)",
        libc::ELOOP => "too many symbolic links (ELOOP)",
        libc::ENOTDIR => "not a directory (ENOTDIR)",
        libc::EDQUOT => "disk quota exceeded (EDQUOT)",
        libc::EFBIG => "file too large (EFBIG)",
        _ => "os error",
    }
}

pub fn format_stage_msg(prefix: &str, detail: &str, errno: i32) -> Vec<u8> {
    let desc = if errno != 0 {
        errno_description(errno)
    } else {
        ""
    };
    let cap = prefix.len() + detail.len() + desc.len() + 4;
    let mut combined = Vec::with_capacity(cap);
    combined.extend_from_slice(prefix.as_bytes());
    if !detail.is_empty() {
        if !combined.is_empty() {
            combined.extend_from_slice(b": ");
        }
        combined.extend_from_slice(detail.as_bytes());
    }
    if !desc.is_empty() {
        if !combined.is_empty() {
            combined.extend_from_slice(b": ");
        }
        combined.extend_from_slice(desc.as_bytes());
    }
    combined
}

pub fn emit_json_error_stage_errno(stage: &str, msg_bytes: &[u8], errno: i32) {
    let mut out = Vec::with_capacity(160 + stage.len() + msg_bytes.len());
    out.extend_from_slice(b"[microfat] {\"event\":\"dispatch_error\",\"timestamp_unix_nano\":");
    let mut ts_buf = [0u8; 24];
    let ts_dec = format_u64_decimal(realtime_ns() as u64, &mut ts_buf);
    out.extend_from_slice(ts_dec);
    out.extend_from_slice(b",\"stage\":\"");
    push_json_escaped(&mut out, stage.as_bytes());
    out.extend_from_slice(b"\",\"error\":\"");
    push_json_escaped(&mut out, msg_bytes);
    out.push(b'"');
    if errno > 0 {
        let mut num_buf = [0u8; 24];
        out.extend_from_slice(b",\"errno\":");
        out.extend_from_slice(format_u64_decimal(errno as u64, &mut num_buf));
        if let Some(name) = errno_name(errno) {
            out.extend_from_slice(b",\"errno_name\":\"");
            out.extend_from_slice(name.as_bytes());
            out.push(b'"');
        }
    }
    out.extend_from_slice(b"}\n");
    write_stderr(&out);
}

pub fn emit_json_error_stage(stage: &str, msg_bytes: &[u8]) {
    emit_json_error_stage_errno(stage, msg_bytes, 0);
}

pub fn emit_json_error(msg_bytes: &[u8]) {
    emit_json_error_stage_errno("launcher_main", msg_bytes, 0);
}

pub fn emit_stage_error(diag: DiagMode, stage: &str, prefix: &str, detail: &str, errno: i32) {
    if diag != DiagMode::Json {
        return;
    }
    let combined = format_stage_msg(prefix, detail, errno);
    emit_json_error_stage_errno(stage, &combined, errno);
}

pub fn fatal_stage(stage: &str, prefix: &str, detail: &str, errno: i32) -> ! {
    enter_fatal_guard();
    let combined = format_stage_msg(prefix, detail, errno);
    if resolve_diag_mode() == DiagMode::Json {
        if stage != "launcher_main" {
            emit_json_error_stage_errno(stage, &combined, errno);
        }
        emit_json_error_stage_errno("launcher_main", &combined, errno);
    }
    write_stderr(b"[microfat] error: ");
    write_stderr(&combined);
    write_stderr(b"\n");
    // SAFETY: terminates process immediately with exit status 1.
    unsafe { libc::_exit(1) }
}

pub fn fatal_after_stage(prefix: &str, detail: &str, errno: i32) -> ! {
    enter_fatal_guard();
    let combined = format_stage_msg(prefix, detail, errno);
    if resolve_diag_mode() == DiagMode::Json {
        emit_json_error_stage_errno("launcher_main", &combined, errno);
    }
    write_stderr(b"[microfat] error: ");
    write_stderr(&combined);
    write_stderr(b"\n");
    // SAFETY: terminates process immediately with exit status 1.
    unsafe { libc::_exit(1) }
}

pub fn fatal_stage_errno(stage: &str, prefix: &str, errno: i32) -> ! {
    fatal_stage(stage, prefix, "", errno)
}

static FATAL_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

fn enter_fatal_guard() {
    if FATAL_IN_PROGRESS.swap(true, Ordering::AcqRel) {
        write_stderr(b"[microfat] error: fatal allocation failure\n");
        // SAFETY: terminates process immediately on re-entrant fatal/OOM path.
        unsafe { libc::_exit(1) }
    }
}

pub fn format_panic_json_line(ts_ns: u64, buf: &mut [u8; 256]) -> &[u8] {
    const PREFIX: &[u8] = b"[microfat] {\"event\":\"dispatch_error\",\"timestamp_unix_nano\":";
    const SUFFIX: &[u8] = b",\"stage\":\"launcher_main\",\"error\":\"internal panic\"}\n";
    let mut num_buf = [0u8; 24];
    let ts_dec = format_u64_decimal(ts_ns, &mut num_buf);
    let mut pos = 0usize;
    buf[pos..pos + PREFIX.len()].copy_from_slice(PREFIX);
    pos += PREFIX.len();
    buf[pos..pos + ts_dec.len()].copy_from_slice(ts_dec);
    pos += ts_dec.len();
    buf[pos..pos + SUFFIX.len()].copy_from_slice(SUFFIX);
    pos += SUFFIX.len();
    &buf[..pos]
}

pub fn fatal_panic() -> ! {
    FATAL_IN_PROGRESS.store(true, Ordering::Release);
    if resolve_diag_mode() == DiagMode::Json {
        let mut buf = [0u8; 256];
        let line = format_panic_json_line(realtime_ns() as u64, &mut buf);
        write_stderr(line);
    }
    write_stderr(b"[microfat] error: internal panic\n");
    // SAFETY: terminates process immediately with exit status 1.
    unsafe { libc::_exit(1) }
}

pub fn fatal(msg: &str) -> ! {
    enter_fatal_guard();
    if resolve_diag_mode() == DiagMode::Json {
        emit_json_error(msg.as_bytes());
    }
    write_stderr(b"[microfat] error: ");
    write_stderr(msg.as_bytes());
    write_stderr(b"\n");
    // SAFETY: terminates process immediately with exit status 1.
    unsafe { libc::_exit(1) }
}

pub fn fatal_pair(prefix: &str, detail: &str) -> ! {
    enter_fatal_guard();
    if resolve_diag_mode() == DiagMode::Json {
        let mut combined = Vec::with_capacity(prefix.len() + 2 + detail.len());
        combined.extend_from_slice(prefix.as_bytes());
        combined.extend_from_slice(b": ");
        combined.extend_from_slice(detail.as_bytes());
        emit_json_error(&combined);
    }
    write_stderr(b"[microfat] error: ");
    write_stderr(prefix.as_bytes());
    write_stderr(b": ");
    write_stderr(detail.as_bytes());
    write_stderr(b"\n");
    // SAFETY: terminates process immediately with exit status 1.
    unsafe { libc::_exit(1) }
}

#[allow(clippy::too_many_arguments)]
pub fn emit_dispatch_telemetry(
    diag: DiagMode,
    host: HostCaps,
    variant: &DispatchVariant<'_>,
    exec_mode_str: &[u8],
    policy_applied: Option<&'static str>,
    override_reason: Option<&[u8]>,
    limits: Option<CgroupLimits>,
    env_lines: &[Vec<u8>],
    cold_extract: bool,
    decomp_ns: u64,
    total_ns: u64,
) {
    if diag == DiagMode::Off {
        return;
    }

    let decomp_us: u64 = if cold_extract {
        (decomp_ns / 1000).max(1)
    } else {
        0
    };
    let total_us: u64 = (total_ns / 1000).max(decomp_us).max(1);

    let arch_bytes = host.expected_arch_bytes();
    let mut host_lvl_buf = [0u8; 8];
    let host_lvl_bytes: &[u8] = match host {
        HostCaps::Amd64(r) => {
            host_lvl_buf[0] = b'v';
            host_lvl_buf[1] = b'0' + cmp::min(r, 9);
            &host_lvl_buf[..2]
        }
        HostCaps::Arm64(mask) => highest_arm64_level_str(mask).as_bytes(),
    };

    let mem_limit = env_val_of(env_lines, b"GOMEMLIMIT").unwrap_or(b"");
    let max_procs = env_val_of(env_lines, b"GOMAXPROCS").unwrap_or(b"");
    let gogc_val = env_val_of(env_lines, b"GOGC").unwrap_or(b"");
    let gc_prof = env_val_of(env_lines, b"MICROFAT_CGROUP_GC_PROFILE").unwrap_or(b"");

    if diag == DiagMode::Json {
        let mut out = Vec::with_capacity(512);
        let mut num_buf = [0u8; 24];
        out.extend_from_slice(b"[microfat] {\"event\":\"dispatch\",\"timestamp_unix_nano\":");
        out.extend_from_slice(format_u64_decimal(realtime_ns() as u64, &mut num_buf));
        out.extend_from_slice(b",\"host_arch\":\"");
        push_json_escaped(&mut out, arch_bytes);
        out.extend_from_slice(b"\",\"host_level\":\"");
        push_json_escaped(&mut out, host_lvl_bytes);
        out.extend_from_slice(b"\",\"selected_variant\":\"");
        push_json_escaped(&mut out, variant.level);
        out.extend_from_slice(b"\",\"selected_sha256\":\"");
        let sha_hex = encode_hex_sha256(&variant.sha256);
        out.extend_from_slice(&sha_hex);
        out.extend_from_slice(b"\",\"selected_size_bytes\":");
        out.extend_from_slice(format_u64_decimal(variant.uncompressed_size, &mut num_buf));
        out.extend_from_slice(b",\"exec_mode\":\"");
        push_json_escaped(&mut out, exec_mode_str);
        out.push(b'"');
        if let Some(pa) = policy_applied {
            out.extend_from_slice(b",\"policy_applied\":\"");
            push_json_escaped(&mut out, pa.as_bytes());
            out.push(b'"');
        }
        if let Some(or_bytes) = override_reason {
            out.extend_from_slice(b",\"policy_reason\":\"");
            push_json_escaped(&mut out, or_bytes);
            out.push(b'"');
        }
        if let Some(lim) = limits {
            out.extend_from_slice(b",\"cgroup_version\":");
            out.extend_from_slice(format_u64_decimal(lim.version as u64, &mut num_buf));
            if let Some(ce) = lim.effective_memory_limit {
                if ce >= 0 {
                    out.extend_from_slice(b",\"cgroup_mem_limit_bytes\":");
                    out.extend_from_slice(format_u64_decimal(ce as u64, &mut num_buf));
                }
            }
            if lim.quota_us > 0 && lim.period_us > 0 {
                out.extend_from_slice(b",\"cgroup_cpu_quota\":");
                out.extend_from_slice(&format_quota_2dec(lim.quota_us, lim.period_us));
            }
        }
        if !mem_limit.is_empty() {
            out.extend_from_slice(b",\"gomemlimit\":\"");
            push_json_escaped(&mut out, mem_limit);
            out.push(b'"');
        }
        if !max_procs.is_empty() {
            out.extend_from_slice(b",\"gomaxprocs\":\"");
            push_json_escaped(&mut out, max_procs);
            out.push(b'"');
        }
        if !gogc_val.is_empty() {
            out.extend_from_slice(b",\"gogc\":\"");
            push_json_escaped(&mut out, gogc_val);
            out.push(b'"');
        }
        if !gc_prof.is_empty() {
            out.extend_from_slice(b",\"gc_profile\":\"");
            push_json_escaped(&mut out, gc_prof);
            out.push(b'"');
        }
        if decomp_us > 0 {
            out.extend_from_slice(b",\"decompression_duration_us\":");
            out.extend_from_slice(format_u64_decimal(decomp_us, &mut num_buf));
        }
        out.extend_from_slice(b",\"total_launcher_us\":");
        out.extend_from_slice(format_u64_decimal(total_us, &mut num_buf));
        out.extend_from_slice(b"}\n");
        write_stderr(&out);
        return;
    }

    let mut out = Vec::with_capacity(256);
    let mut num_buf = [0u8; 24];
    out.extend_from_slice(b"[microfat:debug] host_arch=");
    out.extend_from_slice(arch_bytes);
    out.extend_from_slice(b" host_level=");
    out.extend_from_slice(host_lvl_bytes);
    out.extend_from_slice(b" selected_variant=");
    out.extend_from_slice(variant.level);
    out.extend_from_slice(b" exec_mode=");
    out.extend_from_slice(exec_mode_str);
    out.extend_from_slice(b" gomemlimit=");
    out.extend_from_slice(mem_limit);
    out.extend_from_slice(b" gomaxprocs=");
    out.extend_from_slice(max_procs);
    if !gogc_val.is_empty() {
        out.extend_from_slice(b" gogc=");
        out.extend_from_slice(gogc_val);
    }
    if !gc_prof.is_empty() {
        out.extend_from_slice(b" gc_profile=");
        out.extend_from_slice(gc_prof);
    }
    if let Some(pa) = policy_applied {
        out.extend_from_slice(b" policy=");
        out.extend_from_slice(pa.as_bytes());
        out.extend_from_slice(b" policy_reason=\"");
        out.extend_from_slice(override_reason.unwrap_or(b""));
        out.push(b'"');
    }
    out.extend_from_slice(b" decompress_us=");
    out.extend_from_slice(format_u64_decimal(decomp_us, &mut num_buf));
    out.extend_from_slice(b" total_us=");
    out.extend_from_slice(format_u64_decimal(total_us, &mut num_buf));
    out.push(b'\n');
    write_stderr(&out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errno_names_and_descriptions_cover_runtime_controls() {
        assert_eq!(errno_name(libc::EPERM), Some("EPERM"));
        assert_eq!(errno_name(libc::ENOSYS), Some("ENOSYS"));
        assert_eq!(errno_name(libc::EMFILE), Some("EMFILE"));
        assert_eq!(errno_name(libc::ENOSPC), Some("ENOSPC"));
        assert_eq!(errno_name(libc::EROFS), Some("EROFS"));
        assert_eq!(errno_name(libc::ETXTBSY), Some("ETXTBSY"));
        assert_eq!(errno_name(9999), None);

        assert!(errno_description(libc::ENOSPC).contains("no space left"));
        assert!(errno_description(libc::EROFS).contains("read-only"));
        assert!(errno_description(libc::EMFILE).contains("too many open files"));
        assert!(errno_description(libc::ETXTBSY).contains("text file busy"));

        assert_eq!(
            format_stage_msg("memfd_create failed", "", libc::EPERM),
            b"memfd_create failed: operation not permitted (EPERM)"
        );
        assert_eq!(
            format_stage_msg("cache init failed", "noexec mount", 0),
            b"cache init failed: noexec mount"
        );
    }

    #[test]
    fn format_panic_json_line_matches_schema_within_stack_buffer() {
        let mut buf = [0u8; 256];
        assert_eq!(
            format_panic_json_line(1_700_000_000_000_000_000, &mut buf),
            br#"[microfat] {"event":"dispatch_error","timestamp_unix_nano":1700000000000000000,"stage":"launcher_main","error":"internal panic"}"#
                .as_slice()
                .iter()
                .copied()
                .chain(core::iter::once(b'\n'))
                .collect::<Vec<u8>>()
                .as_slice()
        );
        assert_eq!(
            format_panic_json_line(u64::MAX, &mut buf),
            br#"[microfat] {"event":"dispatch_error","timestamp_unix_nano":18446744073709551615,"stage":"launcher_main","error":"internal panic"}"#
                .as_slice()
                .iter()
                .copied()
                .chain(core::iter::once(b'\n'))
                .collect::<Vec<u8>>()
                .as_slice()
        );
    }

    #[test]
    fn fatal_panic_and_reentrancy_guard_exit_cleanly_in_subprocess() {
        match std::env::var("MICROFAT_TEST_FATAL_CHILD").as_deref() {
            Ok("panic") => fatal_panic(),
            Ok("reentrant") => {
                FATAL_IN_PROGRESS.store(true, Ordering::Release);
                fatal("oom");
            }
            _ => {}
        }

        let exe = std::env::current_exe().expect("current_exe");

        let panic_out = std::process::Command::new(&exe)
            .arg("--exact")
            .arg("telemetry::tests::fatal_panic_and_reentrancy_guard_exit_cleanly_in_subprocess")
            .env("MICROFAT_LOG", "json")
            .env("MICROFAT_TEST_FATAL_CHILD", "panic")
            .output()
            .expect("spawn panic child");
        assert_eq!(panic_out.status.code(), Some(1));
        let panic_stderr = String::from_utf8_lossy(&panic_out.stderr);
        assert!(
            panic_stderr.contains(r#""event":"dispatch_error""#)
                && panic_stderr.contains(r#""stage":"launcher_main""#)
                && panic_stderr.contains(r#""error":"internal panic""#),
            "unexpected panic JSON stderr: {panic_stderr}"
        );
        assert!(
            panic_stderr.contains("[microfat] error: internal panic\n"),
            "missing text error line in panic stderr: {panic_stderr}"
        );

        let reentrant_out = std::process::Command::new(&exe)
            .arg("--exact")
            .arg("telemetry::tests::fatal_panic_and_reentrancy_guard_exit_cleanly_in_subprocess")
            .env("MICROFAT_LOG", "json")
            .env("MICROFAT_TEST_FATAL_CHILD", "reentrant")
            .output()
            .expect("spawn reentrant child");
        assert_eq!(reentrant_out.status.code(), Some(1));
        let reentrant_stderr = String::from_utf8_lossy(&reentrant_out.stderr);
        assert_eq!(
            reentrant_stderr,
            "[microfat] error: fatal allocation failure\n"
        );
    }
}
