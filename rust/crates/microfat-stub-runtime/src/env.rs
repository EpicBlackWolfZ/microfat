//! Process environment construction, `MICROFAT_EXEC_MODE` preservation (#516),
//! `MICROFAT_DISPATCH_MODE` output telemetry, and CPU selection policy resolution.

use alloc::vec::Vec;

use microfat_stub_core::cgroup::{
    compute_gomaxprocs, compute_gomemlimit, parse_byte_size_i64, parse_gc_profile, parse_ratio_bps,
    parse_runtime_memory_limit, profile_default_ratio_bps, resolve_cpu_policy,
    resolve_profile_gogc, retained_memory_limit, CpuPolicy, GcProfile, GogcOutcome,
    DEFAULT_MIN_HEADROOM_BYTES,
};
use microfat_stub_core::format::SelectedVariant;
use microfat_stub_core::microarch::{highest_arm64_level_str, HostCaps, SelectionPolicy};
use microfat_stub_core::policy::{
    encode_hex_sha256, env_key_of, format_u64_decimal, is_microfat_internal_env,
    resolve_selection_policy_bounds, runtime_autotune_enabled,
};

use crate::cgroup_linux::CgroupLimits;
use crate::io::getenv_bytes;

extern "C" {
    static environ: *const *const libc::c_char;
}

pub fn page_aligned_retained_bytes(uncompressed_size: u64, is_memfd: bool) -> i64 {
    if !is_memfd {
        return 0;
    }
    // SAFETY: `libc::sysconf(libc::_SC_PAGESIZE)` is safe and requires no pointers.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page = if ps > 0 { ps as u64 } else { 4096 }.max(4096);
    let rounded = uncompressed_size.saturating_add(page - 1) / page * page;
    i64::try_from(rounded).unwrap_or(0)
}

pub fn resolve_selection_policy_full(
    host: HostCaps,
    force_raw: Option<&[u8]>,
    max_raw: Option<&[u8]>,
    disable_raw: Option<&[u8]>,
    policy_raw: Option<&[u8]>,
    avx512_prot_raw: Option<&[u8]>,
    is_skylake_x: bool,
) -> (SelectionPolicy, Option<&'static str>, Option<Vec<u8>>) {
    let (policy, applied, reason_token) = resolve_selection_policy_bounds(
        host,
        force_raw,
        max_raw,
        disable_raw,
        policy_raw,
        avx512_prot_raw,
        is_skylake_x,
    );
    let reason = match (applied, reason_token) {
        (Some("force_level"), Some(tok)) => {
            let mut r = Vec::with_capacity(b"MICROFAT_FORCE_LEVEL=".len() + tok.len());
            r.extend_from_slice(b"MICROFAT_FORCE_LEVEL=");
            r.extend_from_slice(tok);
            Some(r)
        }
        (Some("max_level"), Some(tok)) => {
            let mut r = Vec::with_capacity(b"MICROFAT_MAX_LEVEL=".len() + tok.len());
            r.extend_from_slice(b"MICROFAT_MAX_LEVEL=");
            r.extend_from_slice(tok);
            Some(r)
        }
        (Some("avx512_downclock_protection"), _) => Some(
            b"Intel Skylake-X/Cascade Lake AVX-512 downclocking protection applied (capped at v3)"
                .to_vec(),
        ),
        (Some("disable_variants"), Some(tok)) => {
            let mut r = Vec::with_capacity(b"MICROFAT_DISABLE_VARIANTS=".len() + tok.len());
            r.extend_from_slice(b"MICROFAT_DISABLE_VARIANTS=");
            r.extend_from_slice(tok);
            Some(r)
        }
        _ => None,
    };
    (policy, applied, reason)
}

pub fn build_exec_env_from(base_env: &[&[u8]], updates: &[(&[u8], &[u8])]) -> Vec<Vec<u8>> {
    let mut entries: Vec<Vec<u8>> = Vec::with_capacity(base_env.len() + updates.len());
    for &raw in base_env {
        let key = env_key_of(raw);
        if is_microfat_internal_env(key) || updates.iter().any(|(uk, _)| *uk == key) {
            continue;
        }
        let mut line = Vec::with_capacity(raw.len() + 1);
        line.extend_from_slice(raw);
        line.push(0);
        entries.push(line);
    }
    for (k, v) in updates {
        let mut line = Vec::with_capacity(k.len() + 1 + v.len() + 1);
        line.extend_from_slice(k);
        line.push(b'=');
        line.extend_from_slice(v);
        line.push(0);
        entries.push(line);
    }
    entries
}

pub fn format_quota_2dec(quota_us: i64, period_us: i64) -> Vec<u8> {
    if quota_us <= 0 || period_us <= 0 {
        return b"0.00".to_vec();
    }
    let mut q = quota_us as u64;
    let mut p = period_us as u64;
    while q > (u64::MAX / 200) && p >= 2 {
        q /= 2;
        p /= 2;
    }
    let scaled = (q.saturating_mul(100).saturating_add(p / 2)) / p.max(1);
    let whole = scaled / 100;
    let frac = (scaled % 100) as u8;
    let mut buf = [0u8; 24];
    let w_dec = format_u64_decimal(whole, &mut buf);
    let mut out = Vec::with_capacity(w_dec.len() + 3);
    out.extend_from_slice(w_dec);
    out.push(b'.');
    out.push(b'0' + (frac / 10));
    out.push(b'0' + (frac % 10));
    out
}

pub fn collect_ambient_env() -> Vec<&'static [u8]> {
    let mut out = Vec::new();
    // SAFETY: `environ` is a NULL-terminated array of NUL-terminated C strings on Linux.
    let mut cur = unsafe { environ };
    if cur.is_null() {
        return out;
    }
    // SAFETY: iterates until NULL terminator in ambient `environ`.
    unsafe {
        while !(*cur).is_null() {
            let p = *cur;
            let len = libc::strlen(p);
            out.push(core::slice::from_raw_parts(p.cast::<u8>(), len));
            cur = cur.add(1);
        }
    }
    out
}

pub fn env_val_of<'a>(env_lines: &'a [Vec<u8>], key: &[u8]) -> Option<&'a [u8]> {
    for line in env_lines {
        let trimmed = line.strip_suffix(b"\0").unwrap_or(line.as_slice());
        if let Some(rest) = trimmed.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix(b"=") {
                return Some(val);
            }
        }
    }
    None
}

pub fn build_runtime_exec_env(
    original_exe: &[u8],
    host: HostCaps,
    variant: &SelectedVariant<'_>,
    exec_mode_str: &[u8],
    policy_applied: Option<&'static str>,
    override_reason: Option<&[u8]>,
    limits: Option<CgroupLimits>,
) -> Vec<Vec<u8>> {
    let ambient = collect_ambient_env();
    let ambient_gomemlimit = ambient
        .iter()
        .find(|e| env_key_of(e) == b"GOMEMLIMIT")
        .and_then(|e| e.iter().position(|&b| b == b'=').map(|i| &e[i + 1..]));
    let has_gomemlimit = ambient_gomemlimit.is_some();
    let has_gomaxprocs = ambient.iter().any(|e| env_key_of(e) == b"GOMAXPROCS");
    let has_gogc = ambient.iter().any(|e| env_key_of(e) == b"GOGC");

    let sha_hex = encode_hex_sha256(&variant.sha256);
    let mut size_buf = [0u8; 24];
    let size_bytes = format_u64_decimal(variant.uncompressed_size, &mut size_buf);

    let arch_bytes = host.expected_arch_bytes();
    let mut host_lvl_buf = [0u8; 8];
    let host_lvl_bytes: &[u8] = match host {
        HostCaps::Amd64(r) => {
            host_lvl_buf[0] = b'v';
            host_lvl_buf[1] = b'0' + core::cmp::min(r, 9);
            &host_lvl_buf[..2]
        }
        HostCaps::Arm64(mask) => highest_arm64_level_str(mask).as_bytes(),
    };

    let mut owned_vals: Vec<(&[u8], Vec<u8>)> = Vec::with_capacity(18);
    owned_vals.push((b"MICROFAT_ORIGINAL_EXE", original_exe.to_vec()));
    owned_vals.push((b"MICROFAT_SELECTED_VARIANT", variant.level.to_vec()));
    owned_vals.push((b"MICROFAT_HOST_ARCH", arch_bytes.to_vec()));
    owned_vals.push((b"MICROFAT_HOST_LEVEL", host_lvl_bytes.to_vec()));
    owned_vals.push((b"MICROFAT_DISPATCH_MODE", exec_mode_str.to_vec()));
    owned_vals.push((b"MICROFAT_SELECTED_SHA256", sha_hex.to_vec()));
    owned_vals.push((b"MICROFAT_SELECTED_SIZE", size_bytes.to_vec()));
    if let Some(pa) = policy_applied {
        owned_vals.push((b"MICROFAT_POLICY_APPLIED", pa.as_bytes().to_vec()));
        if let Some(or_bytes) = override_reason {
            owned_vals.push((b"MICROFAT_OVERRIDE_REASON", or_bytes.to_vec()));
        }
    }

    let autotune = runtime_autotune_enabled(
        getenv_bytes(b"MICROFAT_AUTOTUNE\0"),
        getenv_bytes(b"MICROFAT_DRY_RUN\0"),
    );

    if let Some(lim) = limits {
        let mut ver_buf = [0u8; 24];
        owned_vals.push((
            b"MICROFAT_CGROUP_VERSION",
            format_u64_decimal(lim.version as u64, &mut ver_buf).to_vec(),
        ));

        let gc_profile = parse_gc_profile(getenv_bytes(b"MICROFAT_GC_PROFILE\0"));
        if gc_profile != GcProfile::Default {
            owned_vals.push((
                b"MICROFAT_CGROUP_GC_PROFILE",
                gc_profile.as_str().as_bytes().to_vec(),
            ));
        }

        let ratio_bps = getenv_bytes(b"MICROFAT_MEM_RATIO\0")
            .and_then(parse_ratio_bps)
            .unwrap_or_else(|| profile_default_ratio_bps(gc_profile));

        let mut computed_gomemlimit: Option<i64> = None;
        if let Some(ceiling) = lim.effective_memory_limit {
            if ceiling >= 0 {
                let mut lim_buf = [0u8; 24];
                let ce_bytes = format_u64_decimal(ceiling as u64, &mut lim_buf).to_vec();
                owned_vals.push((b"MICROFAT_CGROUP_LIMIT_BYTES", ce_bytes.clone()));
                owned_vals.push((b"MICROFAT_CGROUP_EFFECTIVE_LIMIT_BYTES", ce_bytes));
            }
            let retained =
                page_aligned_retained_bytes(variant.uncompressed_size, exec_mode_str == b"memfd");
            let adj_limit = retained_memory_limit(ceiling, retained);
            if let Some(budget) =
                compute_gomemlimit(adj_limit, ratio_bps, DEFAULT_MIN_HEADROOM_BYTES)
            {
                computed_gomemlimit = Some(budget);
                let mut mem_buf = [0u8; 24];
                let dec = format_u64_decimal(budget as u64, &mut mem_buf);
                let mut val = Vec::with_capacity(dec.len() + 1);
                val.extend_from_slice(dec);
                val.push(b'B');
                owned_vals.push((b"MICROFAT_CGROUP_GOMEMLIMIT", val.clone()));
                if autotune && !has_gomemlimit {
                    owned_vals.push((b"GOMEMLIMIT", val));
                }
            }
        }

        if lim.quota_us > 0 && lim.period_us > 0 {
            owned_vals.push((
                b"MICROFAT_CGROUP_CPUS",
                format_quota_2dec(lim.quota_us, lim.period_us),
            ));
        }

        if resolve_cpu_policy(getenv_bytes(b"MICROFAT_CPU_POLICY\0")) == CpuPolicy::Static {
            if let Some(cpus) = compute_gomaxprocs(lim.quota_us, lim.period_us) {
                let mut cpu_buf = [0u8; 24];
                let val = format_u64_decimal(cpus as u64, &mut cpu_buf).to_vec();
                owned_vals.push((b"MICROFAT_CGROUP_GOMAXPROCS", val.clone()));
                if autotune && !has_gomaxprocs {
                    owned_vals.push((b"GOMAXPROCS", val));
                }
            }
        }

        let eff_batch_limit = ambient_gomemlimit
            .and_then(parse_runtime_memory_limit)
            .or(computed_gomemlimit);
        let live_heap =
            getenv_bytes(b"MICROFAT_LIVE_HEAP_ESTIMATE\0").and_then(parse_byte_size_i64);
        match resolve_profile_gogc(gc_profile, computed_gomemlimit, eff_batch_limit, live_heap) {
            GogcOutcome::Value(g) => {
                let mut g_buf = [0u8; 24];
                let g_val = format_u64_decimal(g as u64, &mut g_buf).to_vec();
                owned_vals.push((b"MICROFAT_CGROUP_GOGC", g_val.clone()));
                if autotune && !has_gogc {
                    owned_vals.push((b"GOGC", g_val));
                }
            }
            GogcOutcome::Off => {
                owned_vals.push((b"MICROFAT_CGROUP_GOGC", b"off".to_vec()));
                if autotune && !has_gogc {
                    owned_vals.push((b"GOGC", b"off".to_vec()));
                }
            }
            GogcOutcome::SkippedBatchNoLimit => {
                if !has_gogc {
                    owned_vals.push((
                        b"MICROFAT_CGROUP_GOGC_SKIPPED_REASON",
                        b"batch_etl GOGC tuning skipped (no finite effective memory ceiling)"
                            .to_vec(),
                    ));
                }
            }
            GogcOutcome::Unset => {}
        }
    }

    let pairs: Vec<(&[u8], &[u8])> = owned_vals.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    build_exec_env_from(&ambient, &pairs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use microfat_stub_core::microarch::TargetArch;

    fn resolve_selection_policy_from(
        arch: TargetArch,
        force_raw: Option<&[u8]>,
        max_raw: Option<&[u8]>,
        disable_raw: Option<&[u8]>,
    ) -> (SelectionPolicy, Option<&'static str>) {
        let dummy_host = match arch {
            TargetArch::Amd64 => HostCaps::Amd64(4),
            TargetArch::Arm64 => HostCaps::Arm64(1),
        };
        let (policy, applied, _) = resolve_selection_policy_full(
            dummy_host,
            force_raw,
            max_raw,
            disable_raw,
            None,
            None,
            false,
        );
        (policy, applied)
    }

    #[test]
    fn preserves_caller_exec_mode_and_strips_internal_telemetry() {
        let scrubbed = build_exec_env_from(
            &[
                b"PATH=/usr/bin",
                b"MICROFAT_EXEC_MODE=auto",
                b"MICROFAT_DISPATCH_MODE=cache",
                b"MICROFAT_POLICY_APPLIED=spoofed",
                b"MICROFAT_CGROUP_GOMEMLIMIT=1B",
                b"MICROFAT_CGROUP_GOGC=999",
            ],
            &[(b"MICROFAT_DISPATCH_MODE", b"memfd"), (b"GOMAXPROCS", b"2")],
        );
        assert!(scrubbed.iter().any(|x| x == b"PATH=/usr/bin\0"));
        assert!(scrubbed.iter().any(|x| x == b"MICROFAT_EXEC_MODE=auto\0"));
        assert!(scrubbed
            .iter()
            .any(|x| x == b"MICROFAT_DISPATCH_MODE=memfd\0"));
        assert!(!scrubbed
            .iter()
            .any(|x| x == b"MICROFAT_DISPATCH_MODE=cache\0"));
        assert!(!scrubbed
            .iter()
            .any(|x| x.starts_with(b"MICROFAT_POLICY_APPLIED=")));
        assert!(!scrubbed
            .iter()
            .any(|x| x.starts_with(b"MICROFAT_CGROUP_GOMEMLIMIT=")));
        assert!(!scrubbed
            .iter()
            .any(|x| x.starts_with(b"MICROFAT_CGROUP_GOGC=")));
    }

    #[test]
    fn parses_selection_policy_env_combinations() {
        let (p, reason) = resolve_selection_policy_from(
            TargetArch::Amd64,
            Some(b" v2 "),
            Some(b"v3"),
            Some(b"v3,v4"),
        );
        assert_eq!(p.force_rank, Some(2));
        assert_eq!(reason, Some("force_level"));

        let (p_bad, _) =
            resolve_selection_policy_from(TargetArch::Amd64, Some(b"invalid"), None, None);
        assert_eq!(p_bad.force_rank, Some(0));

        let (p_dis, r_dis) = resolve_selection_policy_from(
            TargetArch::Arm64,
            None,
            Some(b"arm64_v9.0"),
            Some(b" v8.2 , v8.1 "),
        );
        assert_eq!(p_dis.max_rank, Some(90));
        assert!(p_dis.is_disabled(82));
        assert!(p_dis.is_disabled(81));
        assert_eq!(r_dis, Some("max_level"));
    }
}
