//! Dependency-free (`no_std`, zero `unsafe`) dispatch policy, environment scrubbing,
//! capability xattr, mount-flag, and octal permission predicates for `microfat` launchers.

use crate::microarch::{parse_normalized_level_rank, HostCaps, SelectionPolicy};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExecMode {
    Auto,
    Memfd,
    Cache,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum DiagMode {
    Off,
    Debug,
    Json,
}

#[inline]
pub fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some((first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Resolves caller execution mode strictly from `MICROFAT_EXEC_MODE` (#516).
///
/// Output-only telemetry variables such as `MICROFAT_DISPATCH_MODE` are never
/// consulted here, preventing parent-to-child feedback loops across `execve`.
#[inline]
pub fn resolve_exec_mode_from(exec_val: Option<&[u8]>) -> ExecMode {
    let raw = exec_val
        .map(trim_ascii_bytes)
        .filter(|s| !s.is_empty())
        .unwrap_or(b"");
    if raw.eq_ignore_ascii_case(b"cache") {
        ExecMode::Cache
    } else if raw.eq_ignore_ascii_case(b"memfd") {
        ExecMode::Memfd
    } else {
        ExecMode::Auto
    }
}

#[inline]
pub fn resolve_diag_mode_from(debug_raw: Option<&[u8]>, log_raw: Option<&[u8]>) -> DiagMode {
    let dbg = debug_raw.unwrap_or(b"");
    let log = log_raw.unwrap_or(b"");
    if dbg.is_empty() && log.is_empty() {
        return DiagMode::Off;
    }
    if (dbg == b"0" || dbg.eq_ignore_ascii_case(b"false")) && log.is_empty() {
        return DiagMode::Off;
    }
    if log.eq_ignore_ascii_case(b"json") {
        return DiagMode::Json;
    }
    DiagMode::Debug
}

#[inline]
pub fn runtime_autotune_enabled(autotune_raw: Option<&[u8]>, dry_run_raw: Option<&[u8]>) -> bool {
    if let Some(v) = dry_run_raw.map(trim_ascii_bytes) {
        if !v.is_empty() && v != b"0" && !v.eq_ignore_ascii_case(b"false") {
            return false;
        }
    }
    if let Some(v) = autotune_raw.map(trim_ascii_bytes) {
        if v == b"0" || v.eq_ignore_ascii_case(b"false") {
            return false;
        }
    }
    true
}

#[inline]
pub fn page_aligned_retained_bytes(uncompressed_size: u64, is_memfd: bool) -> i64 {
    if !is_memfd {
        return 0;
    }
    let sz = <i64 as core::convert::TryFrom<u64>>::try_from(uncompressed_size).unwrap_or(i64::MAX);
    const PAGE: i64 = 4096;
    if sz <= 0 {
        0
    } else {
        sz.saturating_add(PAGE - 1) & !(PAGE - 1)
    }
}

#[inline]
pub fn env_key_of(entry: &[u8]) -> &[u8] {
    match entry.iter().position(|&b| b == b'=') {
        Some(pos) => &entry[..pos],
        None => entry,
    }
}

/// Identifies internal `MICROFAT_*` telemetry/runtime keys stripped on child `execve`
/// entry so spoofed parent telemetry never leaks through.
///
/// Caller policy `MICROFAT_EXEC_MODE` is intentionally excluded so it survives `execve`
/// untouched (#516), while output-only `MICROFAT_DISPATCH_MODE` is included so each
/// launcher emits fresh realized dispatch telemetry.
#[inline]
pub fn is_microfat_internal_env(k: &[u8]) -> bool {
    matches!(
        k,
        b"MICROFAT_ORIGINAL_EXE"
            | b"MICROFAT_SELECTED_VARIANT"
            | b"MICROFAT_HOST_ARCH"
            | b"MICROFAT_HOST_LEVEL"
            | b"MICROFAT_DISPATCH_MODE"
            | b"MICROFAT_SELECTED_SHA256"
            | b"MICROFAT_SELECTED_SIZE"
            | b"MICROFAT_POLICY_APPLIED"
            | b"MICROFAT_OVERRIDE_REASON"
            | b"MICROFAT_CGROUP_VERSION"
            | b"MICROFAT_CGROUP_LIMIT_BYTES"
            | b"MICROFAT_CGROUP_HIGH_BYTES"
            | b"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES"
            | b"MICROFAT_CGROUP_CPUS"
            | b"MICROFAT_CGROUP_GOMEMLIMIT"
            | b"MICROFAT_CGROUP_GOMAXPROCS"
            | b"MICROFAT_CGROUP_GOGC"
            | b"MICROFAT_CGROUP_GC_PROFILE"
            | b"MICROFAT_CGROUP_GOGC_SKIPPED_REASON"
    )
}

#[inline]
pub const fn is_safe_capability_xattr_result(ret: isize, missing_xattr_errno: bool) -> bool {
    ret < 0 && missing_xattr_errno
}

#[inline]
pub const fn is_noexec_mount_flags(flags: u64, st_noexec_mask: u64) -> bool {
    (flags & st_noexec_mask) != 0
}

#[inline]
pub const fn is_unsafe_cache_mode_bits(mode: u32, unsafe_mask: u32) -> bool {
    (mode & unsafe_mask) != 0
}

#[inline]
pub fn format_u64_decimal(mut n: u64, buf: &mut [u8; 24]) -> &[u8] {
    if n == 0 {
        buf[23] = b'0';
        return &buf[23..];
    }
    let mut pos = 24usize;
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[pos..]
}

#[inline]
pub fn encode_hex_sha256(digest: &[u8; 32]) -> [u8; 64] {
    crate::sha256::encode_hex_lower(digest)
}

#[inline]
pub fn encode_hex_8(bytes: &[u8; 8]) -> [u8; 16] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 16];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

/// Evaluates AVX-512 downclocking protection and raw policy rank overrides into a
/// pure `SelectionPolicy` without requiring heap allocation.
pub fn resolve_selection_policy_bounds<'a>(
    host: HostCaps,
    force_raw: Option<&'a [u8]>,
    max_raw: Option<&'a [u8]>,
    disable_raw: Option<&'a [u8]>,
    policy_raw: Option<&[u8]>,
    avx512_prot_raw: Option<&[u8]>,
    is_skylake_x: bool,
) -> (SelectionPolicy, Option<&'static str>, Option<&'a [u8]>) {
    let arch = host.target_arch();
    let mut policy = SelectionPolicy::default_none();
    let mut applied: Option<&'static str> = None;
    let mut reason_token: Option<&'a [u8]> = None;

    if let Some(f) = force_raw.map(trim_ascii_bytes).filter(|s| !s.is_empty()) {
        let rank = parse_normalized_level_rank(arch, f);
        policy.force_rank = Some(rank);
        return (policy, Some("force_level"), Some(f));
    }

    if let Some(m) = max_raw.map(trim_ascii_bytes).filter(|s| !s.is_empty()) {
        let rank = parse_normalized_level_rank(arch, m);
        if rank != 0 {
            policy.max_rank = Some(rank);
            applied = Some("max_level");
            reason_token = Some(m);
        }
    }

    let policy_name = policy_raw.map(trim_ascii_bytes).unwrap_or(b"");
    let prot_val = avx512_prot_raw.map(trim_ascii_bytes).unwrap_or(b"");
    let safe_avx512 = policy_name.eq_ignore_ascii_case(b"safe_avx512")
        || policy_name.eq_ignore_ascii_case(b"no_downclock")
        || prot_val == b"1"
        || prot_val.eq_ignore_ascii_case(b"true")
        || prot_val.eq_ignore_ascii_case(b"yes")
        || prot_val.eq_ignore_ascii_case(b"on");

    if safe_avx512 && is_skylake_x {
        if let HostCaps::Amd64(r) = host {
            if r >= 4 && policy.max_rank.is_none_or(|mr| 3 < mr) {
                policy.max_rank = Some(3);
                applied = Some("avx512_downclock_protection");
                reason_token = None;
            }
        }
    }

    if let Some(d) = disable_raw.map(trim_ascii_bytes).filter(|s| !s.is_empty()) {
        for part in d.split(|&b| b == b',') {
            let tok = trim_ascii_bytes(part);
            if !tok.is_empty() {
                let rank = parse_normalized_level_rank(arch, tok);
                if rank != 0 {
                    policy.push_disabled(rank);
                    if applied.is_none() {
                        applied = Some("disable_variants");
                        reason_token = Some(d);
                    }
                }
            }
        }
    }

    (policy, applied, reason_token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_mode_and_diag_mode_contracts() {
        assert_eq!(resolve_exec_mode_from(None), ExecMode::Auto);
        assert_eq!(resolve_exec_mode_from(Some(b"   ")), ExecMode::Auto);
        assert_eq!(resolve_exec_mode_from(Some(b"MEMFD")), ExecMode::Memfd);
        assert_eq!(resolve_exec_mode_from(Some(b" Cache ")), ExecMode::Cache);
        assert_eq!(resolve_exec_mode_from(Some(b"other")), ExecMode::Auto);

        assert_eq!(resolve_diag_mode_from(None, None), DiagMode::Off);
        assert_eq!(resolve_diag_mode_from(Some(b"0"), None), DiagMode::Off);
        assert_eq!(resolve_diag_mode_from(Some(b"FALSE"), None), DiagMode::Off);
        assert_eq!(
            resolve_diag_mode_from(Some(b" false "), None),
            DiagMode::Debug
        );
        assert_eq!(
            resolve_diag_mode_from(Some(b"0"), Some(b"false")),
            DiagMode::Debug
        );
        assert_eq!(resolve_diag_mode_from(Some(b"1"), None), DiagMode::Debug);
        assert_eq!(
            resolve_diag_mode_from(Some(b"0"), Some(b"text")),
            DiagMode::Debug
        );
        assert_eq!(
            resolve_diag_mode_from(Some(b"0"), Some(b"JsOn")),
            DiagMode::Json
        );
    }

    #[test]
    fn autotune_retention_and_formatting_helpers() {
        assert!(runtime_autotune_enabled(None, None));
        assert!(!runtime_autotune_enabled(None, Some(b"true")));
        assert!(!runtime_autotune_enabled(Some(b"0"), None));
        assert!(!runtime_autotune_enabled(Some(b"FALSE"), Some(b"0")));
        assert!(runtime_autotune_enabled(Some(b"1"), Some(b"false")));

        assert_eq!(page_aligned_retained_bytes(4097, false), 0);
        assert_eq!(page_aligned_retained_bytes(0, true), 0);
        assert_eq!(page_aligned_retained_bytes(1, true), 4096);
        assert_eq!(page_aligned_retained_bytes(4096, true), 4096);
        assert_eq!(page_aligned_retained_bytes(4097, true), 8192);

        let mut dec = [0u8; 24];
        assert_eq!(format_u64_decimal(0, &mut dec), b"0");
        assert_eq!(format_u64_decimal(123456, &mut dec), b"123456");

        assert_eq!(
            encode_hex_8(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
            *b"0123456789abcdef"
        );
        let hex64 = encode_hex_sha256(&[0xaa; 32]);
        assert_eq!(hex64, [b'a'; 64]);
    }

    #[test]
    fn env_stripping_preserves_exec_mode_and_checks_safety_bits() {
        assert_eq!(env_key_of(b"A=B=C"), b"A");
        assert_eq!(env_key_of(b"NOEQUALS"), b"NOEQUALS");
        assert!(!is_microfat_internal_env(b"MICROFAT_EXEC_MODE"));
        assert!(!is_microfat_internal_env(b"PATH"));
        assert!(is_microfat_internal_env(b"MICROFAT_DISPATCH_MODE"));
        assert!(is_microfat_internal_env(b"MICROFAT_SELECTED_VARIANT"));

        assert!(is_safe_capability_xattr_result(-1, true));
        assert!(!is_safe_capability_xattr_result(-1, false));
        assert!(!is_safe_capability_xattr_result(0, true));

        assert!(is_noexec_mount_flags(0x8, 0x8));
        assert!(!is_noexec_mount_flags(0x1, 0x8));
        assert!(is_unsafe_cache_mode_bits(0o777, 0o022));
        assert!(!is_unsafe_cache_mode_bits(0o700, 0o022));
    }

    #[test]
    fn policy_bounds_resolution_handles_avx512_and_overrides() {
        let (p, app, tok) = resolve_selection_policy_bounds(
            HostCaps::Amd64(4),
            None,
            None,
            Some(b"v2"),
            Some(b"safe_avx512"),
            None,
            true,
        );
        assert_eq!(p.max_rank, Some(3));
        assert!(p.is_disabled(2));
        assert_eq!(app, Some("avx512_downclock_protection"));
        assert_eq!(tok, None);

        let (p2, app2, tok2) = resolve_selection_policy_bounds(
            HostCaps::Amd64(4),
            Some(b" v2 "),
            Some(b"v4"),
            None,
            None,
            Some(b"1"),
            true,
        );
        assert_eq!(p2.force_rank, Some(2));
        assert_eq!(app2, Some("force_level"));
        assert_eq!(tok2, Some(b"v2".as_slice()));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn verify_resolve_exec_mode_and_diag_mode_no_panic() {
        let buf: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let has_val: bool = kani::any();
        let opt = if has_val { Some(&buf[..len]) } else { None };
        let mode = resolve_exec_mode_from(opt);
        kani::cover!(mode == ExecMode::Auto);
        kani::cover!(mode == ExecMode::Memfd);
        kani::cover!(mode == ExecMode::Cache);

        let dbg_buf: [u8; 6] = kani::any();
        let log_buf: [u8; 6] = kani::any();
        let d_len: usize = kani::any();
        let l_len: usize = kani::any();
        kani::assume(d_len <= dbg_buf.len() && l_len <= log_buf.len());
        let diag = resolve_diag_mode_from(Some(&dbg_buf[..d_len]), Some(&log_buf[..l_len]));
        kani::cover!(diag == DiagMode::Off);
        kani::cover!(diag == DiagMode::Debug);
        kani::cover!(diag == DiagMode::Json);
    }

    #[kani::proof]
    #[kani::unwind(26)]
    fn verify_internal_env_scrubber_preserves_exec_mode() {
        // `#516`: caller MICROFAT_EXEC_MODE must never be classified as an internal stripped key.
        assert!(!is_microfat_internal_env(b"MICROFAT_EXEC_MODE"));
        assert!(is_microfat_internal_env(b"MICROFAT_DISPATCH_MODE"));

        let buf: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let entry = &buf[..len];
        let key = env_key_of(entry);
        if is_microfat_internal_env(key) {
            assert!(key.starts_with(b"MICROFAT_"));
            assert!(key != b"MICROFAT_EXEC_MODE");
        }
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn verify_selection_policy_bounds_avx512_cap() {
        let host_rank: u8 = kani::any();
        kani::assume((1..=4).contains(&host_rank));
        let is_skylake: bool = kani::any();
        let max_choice: u8 = kani::any();
        let max_raw = match max_choice {
            0 => None,
            1 => Some(b"v2".as_slice()),
            2 => Some(b"v4".as_slice()),
            _ => Some(b"bad".as_slice()),
        };
        let policy_choice: bool = kani::any();
        let policy_raw = if policy_choice {
            Some(b"safe_avx512".as_slice())
        } else {
            None
        };
        let (policy, _, _) = resolve_selection_policy_bounds(
            HostCaps::Amd64(host_rank),
            None,
            max_raw,
            None,
            policy_raw,
            None,
            is_skylake,
        );
        if policy_choice && is_skylake && host_rank >= 4 {
            assert!(policy.max_rank.is_some());
            if let Some(mr) = policy.max_rank {
                assert!(mr <= 3);
            }
        }
    }

    #[kani::proof]
    fn verify_cache_mode_noexec_and_capability_predicates() {
        let mode: u32 = kani::any();
        let mask: u32 = kani::any();
        assert_eq!(is_unsafe_cache_mode_bits(mode, mask), (mode & mask) != 0);
        if (mask & 0o022) == 0o022 && (mode & 0o022) != 0 {
            assert!(is_unsafe_cache_mode_bits(mode, mask));
        }

        let flags: u64 = kani::any();
        let st_noexec: u64 = 0x8;
        assert_eq!(
            is_noexec_mount_flags(flags, st_noexec),
            (flags & st_noexec) != 0
        );

        let ret: isize = kani::any();
        let missing: bool = kani::any();
        let safe = is_safe_capability_xattr_result(ret, missing);
        if ret >= 0 || !missing {
            assert!(!safe);
        }
    }
}
