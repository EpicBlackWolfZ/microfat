//! Help output, binary diagnostics, and prospective runtime tuning info (`--microfat:help`/`info`).

use alloc::vec::Vec;

use microfat_stub_core::cgroup::{
    compute_gomaxprocs, compute_gomemlimit, parse_byte_size_i64, parse_gc_profile, parse_ratio_bps,
    parse_runtime_memory_limit, profile_default_ratio_bps, resolve_cpu_policy,
    resolve_profile_gogc, retained_memory_limit, CpuPolicy, GcProfile, GogcOutcome,
    DEFAULT_MIN_HEADROOM_BYTES, UNLIMITED_CGROUP_V1_THRESHOLD,
};
use microfat_stub_core::microarch::{highest_arm64_level_str, HostCaps};
use microfat_stub_core::policy::{
    encode_hex_sha256, env_key_of, format_u64_decimal, resolve_exec_mode_from,
    runtime_autotune_enabled, ExecMode,
};
use microfat_stub_runtime::cgroup_linux::{resolve_cgroup_limits_custom, CgroupLimits};
use microfat_stub_runtime::cpuid::detect_host_feature_names;
use microfat_stub_runtime::env::{collect_ambient_env, page_aligned_retained_bytes};
use microfat_stub_runtime::io::{getenv_bytes, write_stdout};
use microfat_stub_runtime::telemetry::push_json_escaped;

use crate::ParsedFullIndex;

const FLAG_INFO_JSON: &[u8] = b"--microfat:info=json";

pub fn has_json_flag(args: &[&[u8]]) -> bool {
    args.iter().any(|&a| a == b"--json" || a == b"-json")
}

pub fn is_info_json(arg1: &[u8], rest_args: &[&[u8]]) -> bool {
    arg1 == FLAG_INFO_JSON || has_json_flag(rest_args)
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    let mut buf = [0u8; 24];
    out.extend_from_slice(format_u64_decimal(v, &mut buf));
}

fn push_ratio_bps(out: &mut Vec<u8>, bps: u64) {
    let whole = bps / 10_000;
    let frac = bps % 10_000;
    push_u64(out, whole);
    if frac == 0 {
        return;
    }
    let digits = [
        b'0' + ((frac / 1000) % 10) as u8,
        b'0' + ((frac / 100) % 10) as u8,
        b'0' + ((frac / 10) % 10) as u8,
        b'0' + (frac % 10) as u8,
    ];
    let mut len = 4;
    while len > 0 && digits[len - 1] == b'0' {
        len -= 1;
    }
    out.push(b'.');
    out.extend_from_slice(&digits[..len]);
}

fn push_quota(out: &mut Vec<u8>, quota_us: i64, period_us: i64) {
    if quota_us <= 0 || period_us <= 0 {
        out.push(b'0');
        return;
    }
    let q = quota_us as u64;
    let p = period_us as u64;
    let mut whole = q / p;
    let mut rem = q % p;
    let mut digits = [0u8; 6];
    for d in &mut digits {
        // `p` in Linux cgroup cpu.max/cfs_period_us is at most 1_000_000_000; guard against overflow.
        if rem <= u64::MAX / 10 {
            rem *= 10;
            *d = (rem / p) as u8;
            rem %= p;
        } else {
            let scaled = (rem >> 4) * 10;
            let p_scaled = (p >> 4).max(1);
            *d = core::cmp::min(9, (scaled / p_scaled) as u8);
            rem = scaled % p_scaled;
        }
    }
    if rem >= p / 2 {
        let mut carry = 1u8;
        for d in digits.iter_mut().rev() {
            let sum = *d + carry;
            *d = sum % 10;
            carry = sum / 10;
            if carry == 0 {
                break;
            }
        }
        whole = whole.saturating_add(u64::from(carry));
    }
    push_u64(out, whole);
    let mut len = digits.len();
    while len > 0 && digits[len - 1] == 0 {
        len -= 1;
    }
    if len == 0 {
        return;
    }
    out.push(b'.');
    for &d in &digits[..len] {
        out.push(b'0' + d);
    }
}

fn host_level_bytes(host: HostCaps, buf: &mut [u8; 8]) -> &[u8] {
    match host {
        HostCaps::Amd64(r) => {
            buf[0] = b'v';
            buf[1] = b'0' + core::cmp::min(r, 9);
            &buf[..2]
        }
        HostCaps::Arm64(mask) => highest_arm64_level_str(mask).as_bytes(),
    }
}

fn requested_exec_mode_str() -> &'static str {
    match resolve_exec_mode_from(getenv_bytes(b"MICROFAT_EXEC_MODE\0")) {
        ExecMode::Auto => "auto",
        ExecMode::Memfd => "memfd",
        ExecMode::Cache => "cache",
    }
}

fn autotune_status_str() -> &'static str {
    if !runtime_autotune_enabled(
        getenv_bytes(b"MICROFAT_AUTOTUNE\0"),
        getenv_bytes(b"MICROFAT_DRY_RUN\0"),
    ) {
        let opt = getenv_bytes(b"MICROFAT_AUTOTUNE\0")
            .map(microfat_stub_core::lifecycle::trim_ascii_ws)
            .unwrap_or(b"");
        if opt == b"0" || opt.eq_ignore_ascii_case(b"false") {
            return "disabled";
        }
        return "dry-run";
    }
    "enabled"
}

fn is_finite_limit(v: Option<i64>) -> bool {
    matches!(v, Some(n) if (0..UNLIMITED_CGROUP_V1_THRESHOLD).contains(&n))
}

#[derive(Clone)]
struct EnvValueState {
    present: bool,
    value: Vec<u8>,
    source: &'static str,
}

#[derive(Clone)]
struct RuntimeCandidatePlan {
    exec_mode: &'static str,
    retained_bytes: i64,
    available: bool,
    gomemlimit: Vec<u8>,
    gomemlimit_bytes: i64,
    gomaxprocs: i64,
    gomaxprocs_value: Vec<u8>,
    gogc: Vec<u8>,
    gc_profile: &'static str,
    applied_ratio_bps: u64,
    constraining_limit: &'static str,
    gogc_skipped_reason: &'static str,
    env_gomemlimit: EnvValueState,
    env_gomaxprocs: EnvValueState,
    env_gogc: EnvValueState,
}

fn initial_env_state(ambient: &[&[u8]], key: &[u8]) -> (EnvValueState, Option<Vec<u8>>) {
    for &raw in ambient {
        if env_key_of(raw) == key {
            let val = raw
                .iter()
                .position(|&b| b == b'=')
                .map_or(b"".as_slice(), |i| &raw[i + 1..])
                .to_vec();
            return (
                EnvValueState {
                    present: true,
                    value: val.clone(),
                    source: "inherited",
                },
                Some(val),
            );
        }
    }
    (
        EnvValueState {
            present: false,
            value: Vec::new(),
            source: "unset",
        },
        None,
    )
}

fn build_candidate_plan(
    ambient: &[&[u8]],
    selected_uncompressed_size: u64,
    limits: Option<CgroupLimits>,
    collected: bool,
    exec_mode: &'static str,
    autotune_status: &'static str,
    cpu_policy: CpuPolicy,
) -> RuntimeCandidatePlan {
    let (mut env_gomemlimit, inherited_mem) = initial_env_state(ambient, b"GOMEMLIMIT");
    let (mut env_gomaxprocs, inherited_procs) = initial_env_state(ambient, b"GOMAXPROCS");
    let (mut env_gogc, inherited_gogc) = initial_env_state(ambient, b"GOGC");
    let retained_bytes =
        page_aligned_retained_bytes(selected_uncompressed_size, exec_mode == "memfd");

    let mut plan = RuntimeCandidatePlan {
        exec_mode,
        retained_bytes,
        available: collected,
        gomemlimit: Vec::new(),
        gomemlimit_bytes: 0,
        gomaxprocs: 0,
        gomaxprocs_value: Vec::new(),
        gogc: Vec::new(),
        gc_profile: "",
        applied_ratio_bps: 0,
        constraining_limit: "",
        gogc_skipped_reason: "",
        env_gomemlimit: env_gomemlimit.clone(),
        env_gomaxprocs: env_gomaxprocs.clone(),
        env_gogc: env_gogc.clone(),
    };

    if !collected {
        return plan;
    }

    let lim = limits.unwrap_or(CgroupLimits {
        version: 0,
        memory_limit: None,
        memory_high: None,
        effective_memory_limit: None,
        live_memfd_ceiling: None,
        quota_us: 0,
        period_us: 0,
    });
    let gc_profile = parse_gc_profile(getenv_bytes(b"MICROFAT_GC_PROFILE\0"));
    if gc_profile != GcProfile::Default {
        plan.gc_profile = gc_profile.as_str();
    }
    let ratio_bps = getenv_bytes(b"MICROFAT_MEM_RATIO\0")
        .and_then(parse_ratio_bps)
        .unwrap_or_else(|| profile_default_ratio_bps(gc_profile));
    plan.applied_ratio_bps = ratio_bps;

    let mut computed_gomemlimit: Option<i64> = None;
    if let Some(ceiling) = lim.effective_memory_limit {
        if ceiling == 0 {
            plan.gomemlimit = b"0B".to_vec();
            plan.constraining_limit = lim.constraining_limit();
        } else {
            let adj_limit = retained_memory_limit(ceiling, retained_bytes);
            if let Some(budget) =
                compute_gomemlimit(adj_limit, ratio_bps, DEFAULT_MIN_HEADROOM_BYTES)
            {
                computed_gomemlimit = Some(budget);
                plan.gomemlimit_bytes = budget;
                let mut tmp = Vec::with_capacity(24);
                push_u64(&mut tmp, budget as u64);
                tmp.push(b'B');
                plan.gomemlimit = tmp;
                let cl = lim.constraining_limit();
                plan.constraining_limit = if cl.is_empty() { "max" } else { cl };
            }
        }
    }

    if cpu_policy == CpuPolicy::Static {
        if let Some(cpus) = compute_gomaxprocs(lim.quota_us, lim.period_us) {
            plan.gomaxprocs = cpus as i64;
            let mut tmp = Vec::with_capacity(12);
            push_u64(&mut tmp, cpus as u64);
            plan.gomaxprocs_value = tmp;
        }
    }

    let eff_batch_limit = inherited_mem
        .as_deref()
        .and_then(parse_runtime_memory_limit)
        .or(computed_gomemlimit);
    let live_heap = getenv_bytes(b"MICROFAT_LIVE_HEAP_ESTIMATE\0").and_then(parse_byte_size_i64);
    match resolve_profile_gogc(gc_profile, computed_gomemlimit, eff_batch_limit, live_heap) {
        GogcOutcome::Value(g) => {
            let mut tmp = Vec::with_capacity(12);
            push_u64(&mut tmp, g as u64);
            plan.gogc = tmp;
        }
        GogcOutcome::Off => {
            plan.gogc = b"off".to_vec();
        }
        GogcOutcome::SkippedBatchNoLimit => {
            plan.gogc_skipped_reason =
                "batch_etl GOGC tuning skipped (no finite effective memory ceiling)";
        }
        GogcOutcome::Unset => {}
    }

    if autotune_status == "enabled" {
        if inherited_mem.is_none() && !plan.gomemlimit.is_empty() {
            env_gomemlimit = EnvValueState {
                present: true,
                value: plan.gomemlimit.clone(),
                source: "autotune",
            };
        }
        if inherited_procs.is_none() && !plan.gomaxprocs_value.is_empty() {
            env_gomaxprocs = EnvValueState {
                present: true,
                value: plan.gomaxprocs_value.clone(),
                source: "autotune",
            };
        }
        if inherited_gogc.is_none() && !plan.gogc.is_empty() {
            env_gogc = EnvValueState {
                present: true,
                value: plan.gogc.clone(),
                source: "autotune",
            };
        }
    }

    plan.env_gomemlimit = env_gomemlimit;
    plan.env_gomaxprocs = env_gomaxprocs;
    plan.env_gogc = env_gogc;
    plan
}

pub fn print_help(
    index: &ParsedFullIndex<'_>,
    host: HostCaps,
    selected_idx: Option<usize>,
    policy_applied: Option<&'static str>,
    override_reason: Option<&[u8]>,
    selection_err: Option<&str>,
) {
    let mut host_lvl_buf = [0u8; 8];
    let host_lvl = host_level_bytes(host, &mut host_lvl_buf);
    let mut out = Vec::with_capacity(2048);

    out.extend_from_slice(b"Microfat Universal Launcher\nApplication:   ");
    out.extend_from_slice(index.app_name());
    out.extend_from_slice(b"\nTarget Arch:   ");
    out.extend_from_slice(index.target_os());
    out.push(b'/');
    out.extend_from_slice(index.target_arch());
    out.extend_from_slice(b"\nHost CPU:      ");
    out.extend_from_slice(host.expected_arch_bytes());
    out.extend_from_slice(b" (");
    out.extend_from_slice(index.target_arch());
    out.extend_from_slice(b" level ");
    out.extend_from_slice(host_lvl);
    out.extend_from_slice(b")\nAuto-Selected: ");
    if let Some(i) = selected_idx {
        out.extend_from_slice(index.variant_level(i));
    } else {
        out.extend_from_slice(b"unavailable");
    }
    out.push(b'\n');
    if let Some(pa) = policy_applied {
        out.extend_from_slice(b"Policy Override: ");
        out.extend_from_slice(pa.as_bytes());
        out.extend_from_slice(b" (");
        out.extend_from_slice(override_reason.unwrap_or(b""));
        out.extend_from_slice(b")\n");
    }
    out.extend_from_slice(
        b"\nMeta-Commands:\n\
  --microfat:info [--json]     Print host CPU capabilities, cgroup auto-tuning limits, and variants\n\
  --microfat:prewarm[=LVL]     Pre-extract optimal (or all) variants into cache and exit\n\
  --microfat:trim              Trim unused variants on disk, keeping launcher stub & cgroup auto-tuning\n\
  --microfat:trim-to PATH      Extract trimmed single-variant fat binary to a specific path\n\
  --microfat:optimize          Permanently extract raw uncompressed variant ELF over this file\n\
  --microfat:optimize-to PATH  Extract raw uncompressed variant ELF to a specific path\n\
  --microfat:help              Show this launcher help message\n\n\
Transformation Options:\n\
  --microfat:metadata-policy=strict|strip  Metadata policy (strict preserves xattrs/ownership, strip clears)\n\
  --microfat:break-hardlinks               Allow severing multi-link file on in-place transformation\n\n\
Policy Environment Variables:\n\
  MICROFAT_FORCE_LEVEL         Pin execution to a specific variant level (e.g. v1, v3)\n\
  MICROFAT_MAX_LEVEL           Cap selection ceiling (e.g. v3)\n\
  MICROFAT_DISABLE_VARIANTS    Comma-separated list of variants to skip (e.g. v4)\n\
  MICROFAT_POLICY              Policy preset (e.g. safe_avx512, no_downclock)\n\
  MICROFAT_AVX512_DOWNCLOCK_PROTECTION  Enable Intel Skylake-X/Cascade Lake downclock mitigation (1/true)\n\
  MICROFAT_CACHE_DIR           Custom destination cache directory\n\
  MICROFAT_EXEC_MODE           Execution policy: auto (default, cache-first), memfd or cache\n\
  MICROFAT_CPU_POLICY          CPU tuning: native (default, Go 1.25+ adaptation) or static floor quota\n\n\
All other arguments and flags are forwarded directly to the application.\n",
    );
    if let Some(err_msg) = selection_err {
        out.extend_from_slice(b"Selection Error: ");
        out.extend_from_slice(err_msg.as_bytes());
        out.push(b'\n');
    }
    write_stdout(&out);
}

fn push_env_entry_json(out: &mut Vec<u8>, key: &str, state: &EnvValueState) {
    out.extend_from_slice(b"        \"");
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(b"\": {\n          \"present\": ");
    out.extend_from_slice(if state.present { b"true" } else { b"false" });
    out.extend_from_slice(b",\n          \"value\": \"");
    push_json_escaped(out, &state.value);
    out.extend_from_slice(b"\",\n          \"source\": \"");
    out.extend_from_slice(state.source.as_bytes());
    out.extend_from_slice(b"\"\n        }");
}

#[allow(clippy::too_many_arguments)]
pub fn print_info(
    index: &ParsedFullIndex<'_>,
    host: HostCaps,
    selected_idx: Option<usize>,
    policy_applied: Option<&'static str>,
    override_reason: Option<&[u8]>,
    fat_size: u64,
    json_output: bool,
    selection_err: Option<&str>,
) {
    let mut host_lvl_buf = [0u8; 8];
    let host_lvl = host_level_bytes(host, &mut host_lvl_buf);
    let requested_mode = requested_exec_mode_str();
    let autotune_status = autotune_status_str();
    let cpu_policy = resolve_cpu_policy(getenv_bytes(b"MICROFAT_CPU_POLICY\0"));
    let limits = resolve_cgroup_limits_custom(b"/sys/fs/cgroup", b"/proc/self/cgroup\0");
    let collected = limits.is_some_and(|l| l.version > 0);
    let cg_version = limits.map_or(0, |l| l.version);
    let mem_limit_val = limits.and_then(|l| l.memory_limit);
    let mem_high_val = limits.and_then(|l| l.memory_high);
    let eff_mem_val = limits.and_then(|l| l.effective_memory_limit);
    let quota_us = limits.map_or(0, |l| l.quota_us);
    let period_us = limits.map_or(0, |l| l.period_us);
    let cpu_finite = quota_us > 0 && period_us > 0;

    let selected_summary = selected_idx.map(|i| index.variant_summary(i));
    let selected_size = selected_summary.as_ref().map_or(0, |s| s.uncompressed_size);
    let ambient = collect_ambient_env();
    let candidate_modes: &[&'static str] = if selected_summary.is_none() {
        &[]
    } else if requested_mode == "auto" {
        &["cache", "memfd"]
    } else if requested_mode == "cache" {
        &["cache"]
    } else {
        &["memfd"]
    };
    let mut candidates = Vec::with_capacity(candidate_modes.len());
    for &mode in candidate_modes {
        candidates.push(build_candidate_plan(
            &ambient,
            selected_size,
            limits,
            collected,
            mode,
            autotune_status,
            cpu_policy,
        ));
    }

    let features = detect_host_feature_names();
    let diag = index.diagnostics();

    if json_output {
        let mut out = Vec::with_capacity(4096);
        out.extend_from_slice(b"{\n  \"app_name\": \"");
        push_json_escaped(&mut out, index.app_name());
        out.extend_from_slice(b"\",\n  \"target_os\": \"");
        push_json_escaped(&mut out, index.target_os());
        out.extend_from_slice(b"\",\n  \"target_arch\": \"");
        push_json_escaped(&mut out, index.target_arch());
        out.extend_from_slice(b"\",\n  \"fat_binary_size\": ");
        push_u64(&mut out, fat_size);
        out.extend_from_slice(b",\n  \"container_format\": \"");
        out.extend_from_slice(diag.container_format.as_bytes());
        out.push(b'"');
        out.extend_from_slice(b",\n  \"stub_engine\": \"rust-full\"");
        if diag.total_block_count > 0 {
            out.extend_from_slice(b",\n  \"total_block_count\": ");
            push_u64(&mut out, diag.total_block_count as u64);
        }
        if diag.unique_block_count > 0 {
            out.extend_from_slice(b",\n  \"unique_block_count\": ");
            push_u64(&mut out, diag.unique_block_count as u64);
        }
        if diag.deduplicated_block_count > 0 {
            out.extend_from_slice(b",\n  \"deduplicated_block_count\": ");
            push_u64(&mut out, diag.deduplicated_block_count as u64);
        }
        if !diag.elffilter_version.is_empty() {
            out.extend_from_slice(b",\n  \"elffilter_version\": \"");
            out.extend_from_slice(diag.elffilter_version.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b",\n  \"host_os\": \"linux\",\n  \"host_arch\": \"");
        out.extend_from_slice(host.expected_arch_bytes());
        out.extend_from_slice(b"\",\n  \"host_level\": \"");
        out.extend_from_slice(host_lvl);
        out.extend_from_slice(b"\",\n  \"selected_variant\": \"");
        if let Some(s) = &selected_summary {
            push_json_escaped(&mut out, s.level);
        }
        out.extend_from_slice(b"\",\n  \"selected_size\": ");
        push_u64(&mut out, selected_size);
        if let Some(err_msg) = selection_err {
            out.extend_from_slice(b",\n  \"selection_error\": \"");
            push_json_escaped(&mut out, err_msg.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b",\n  \"exec_mode\": \"");
        out.extend_from_slice(requested_mode.as_bytes());
        out.push(b'"');
        if let Some(pa) = policy_applied {
            out.extend_from_slice(b",\n  \"policy_applied\": \"");
            out.extend_from_slice(pa.as_bytes());
            out.push(b'"');
        }
        if let Some(reason) = override_reason {
            if !reason.is_empty() {
                out.extend_from_slice(b",\n  \"policy_reason\": \"");
                push_json_escaped(&mut out, reason);
                out.push(b'"');
            }
        }
        if let Some((off, sz, id, sha)) = index.dict_summary() {
            if sz > 0 {
                out.extend_from_slice(b",\n  \"dictionary_offset\": ");
                push_u64(&mut out, off);
                out.extend_from_slice(b",\n  \"dictionary_size\": ");
                push_u64(&mut out, sz);
                out.extend_from_slice(b",\n  \"dictionary_sha256\": \"");
                out.extend_from_slice(&encode_hex_sha256(&sha));
                out.extend_from_slice(b"\",\n  \"dictionary_id\": ");
                push_u64(&mut out, u64::from(id));
            }
        }

        let cg_status = if collected { "collected" } else { "unknown" };
        let mem_lim_status = if collected && is_finite_limit(mem_limit_val) {
            "finite"
        } else {
            "unknown"
        };
        let mem_high_status = if collected && is_finite_limit(mem_high_val) {
            "finite"
        } else {
            "unknown"
        };
        let eff_mem_status = if collected && is_finite_limit(eff_mem_val) {
            "finite"
        } else {
            "unknown"
        };
        let cpu_status = if collected && cpu_finite {
            "finite"
        } else {
            "unknown"
        };

        out.extend_from_slice(b",\n  \"cgroup\": {\n    \"version\": ");
        push_u64(&mut out, cg_version.max(0) as u64);
        out.extend_from_slice(b",\n    \"status\": \"");
        out.extend_from_slice(cg_status.as_bytes());
        out.extend_from_slice(b"\",\n    \"memory_limit_bytes\": ");
        push_u64(&mut out, mem_limit_val.unwrap_or(0).max(0) as u64);
        out.extend_from_slice(b",\n    \"memory_limit_status\": \"");
        out.extend_from_slice(mem_lim_status.as_bytes());
        if let Some(h) = mem_high_val.filter(|&v| v > 0) {
            out.extend_from_slice(b"\",\n    \"memory_high_bytes\": ");
            push_u64(&mut out, h as u64);
            out.extend_from_slice(b",\n    \"memory_high_status\": \"");
        } else {
            out.extend_from_slice(b"\",\n    \"memory_high_status\": \"");
        }
        out.extend_from_slice(mem_high_status.as_bytes());
        if let Some(e) = eff_mem_val.filter(|&v| v > 0) {
            out.extend_from_slice(b"\",\n    \"effective_memory_limit_bytes\": ");
            push_u64(&mut out, e as u64);
            out.extend_from_slice(b",\n    \"effective_memory_limit_status\": \"");
        } else {
            out.extend_from_slice(b"\",\n    \"effective_memory_limit_status\": \"");
        }
        out.extend_from_slice(eff_mem_status.as_bytes());
        out.extend_from_slice(b"\",\n    \"cpu_quota\": ");
        if cpu_finite {
            push_quota(&mut out, quota_us, period_us);
        } else {
            out.push(b'0');
        }
        out.extend_from_slice(b",\n    \"cpu_quota_status\": \"");
        out.extend_from_slice(cpu_status.as_bytes());
        out.push(b'"');
        if candidates.len() == 1 {
            let p = &candidates[0];
            if !p.gomemlimit.is_empty() {
                out.extend_from_slice(b",\n    \"gomemlimit\": \"");
                push_json_escaped(&mut out, &p.gomemlimit);
                out.push(b'"');
            }
            if p.gomaxprocs > 0 {
                out.extend_from_slice(b",\n    \"gomaxprocs\": ");
                push_u64(&mut out, p.gomaxprocs as u64);
            }
            if !p.gogc.is_empty() {
                out.extend_from_slice(b",\n    \"gogc\": \"");
                push_json_escaped(&mut out, &p.gogc);
                out.push(b'"');
            }
            if !p.gc_profile.is_empty() {
                out.extend_from_slice(b",\n    \"gc_profile\": \"");
                out.extend_from_slice(p.gc_profile.as_bytes());
                out.push(b'"');
            }
        }
        out.extend_from_slice(b"\n  },\n  \"runtime\": {\n    \"autotune\": \"");
        out.extend_from_slice(autotune_status.as_bytes());
        out.extend_from_slice(b"\",\n    \"cpu_policy\": \"");
        out.extend_from_slice(if cpu_policy == CpuPolicy::Native {
            b"native"
        } else {
            b"static"
        });
        out.extend_from_slice(b"\",\n    \"candidates\": [");
        for (i, c) in candidates.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"\n      {\n        \"exec_mode\": \"");
            out.extend_from_slice(c.exec_mode.as_bytes());
            out.extend_from_slice(b"\",\n        \"retained_executable_bytes\": ");
            push_u64(&mut out, c.retained_bytes.max(0) as u64);
            out.extend_from_slice(b",\n        \"tuning\": {\n          \"available\": ");
            out.extend_from_slice(if c.available { b"true" } else { b"false" });
            if !c.gomemlimit.is_empty() {
                out.extend_from_slice(b",\n          \"gomemlimit\": \"");
                push_json_escaped(&mut out, &c.gomemlimit);
                out.push(b'"');
            }
            if c.gomemlimit_bytes > 0 {
                out.extend_from_slice(b",\n          \"gomemlimit_bytes\": ");
                push_u64(&mut out, c.gomemlimit_bytes as u64);
            }
            if c.gomaxprocs > 0 {
                out.extend_from_slice(b",\n          \"gomaxprocs\": ");
                push_u64(&mut out, c.gomaxprocs as u64);
            }
            if !c.gomaxprocs_value.is_empty() {
                out.extend_from_slice(b",\n          \"gomaxprocs_value\": \"");
                push_json_escaped(&mut out, &c.gomaxprocs_value);
                out.push(b'"');
            }
            if !c.gogc.is_empty() {
                out.extend_from_slice(b",\n          \"gogc\": \"");
                push_json_escaped(&mut out, &c.gogc);
                out.push(b'"');
            }
            if !c.gc_profile.is_empty() {
                out.extend_from_slice(b",\n          \"gc_profile\": \"");
                out.extend_from_slice(c.gc_profile.as_bytes());
                out.push(b'"');
            }
            if c.applied_ratio_bps > 0 {
                out.extend_from_slice(b",\n          \"applied_ratio\": ");
                push_ratio_bps(&mut out, c.applied_ratio_bps);
            }
            if !c.constraining_limit.is_empty() {
                out.extend_from_slice(b",\n          \"constraining_limit\": \"");
                out.extend_from_slice(c.constraining_limit.as_bytes());
                out.push(b'"');
            }
            if !c.gogc_skipped_reason.is_empty() {
                out.extend_from_slice(b",\n          \"gogc_skipped_reason\": \"");
                out.extend_from_slice(c.gogc_skipped_reason.as_bytes());
                out.push(b'"');
            }
            out.extend_from_slice(b"\n        },\n        \"effective_environment\": {\n");
            push_env_entry_json(&mut out, "GOMEMLIMIT", &c.env_gomemlimit);
            out.extend_from_slice(b",\n");
            push_env_entry_json(&mut out, "GOMAXPROCS", &c.env_gomaxprocs);
            out.extend_from_slice(b",\n");
            push_env_entry_json(&mut out, "GOGC", &c.env_gogc);
            out.extend_from_slice(b"\n        }\n      }");
        }
        out.extend_from_slice(b"\n    ]\n  },\n  \"variants\": [");
        for i in 0..index.variant_count() {
            if i > 0 {
                out.push(b',');
            }
            let v = index.variant_summary(i);
            out.extend_from_slice(b"\n    {\n      \"level\": \"");
            push_json_escaped(&mut out, v.level);
            out.extend_from_slice(b"\",\n      \"offset\": ");
            push_u64(&mut out, v.offset);
            out.extend_from_slice(b",\n      \"compressed_size\": ");
            push_u64(&mut out, v.compressed_size);
            out.extend_from_slice(b",\n      \"uncompressed_size\": ");
            push_u64(&mut out, v.uncompressed_size);
            out.extend_from_slice(b",\n      \"sha256\": \"");
            out.extend_from_slice(&encode_hex_sha256(&v.sha256));
            out.extend_from_slice(b"\",\n      \"compression\": \"");
            out.extend_from_slice(v.compression.as_bytes());
            out.extend_from_slice(b"\"\n    }");
        }
        out.extend_from_slice(b"\n  ],\n  \"host_features\": [");
        for (i, feat) in features.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            out.extend_from_slice(b"\n    \"");
            out.extend_from_slice(feat.as_bytes());
            out.push(b'"');
        }
        out.extend_from_slice(b"\n  ]\n}\n");
        write_stdout(&out);
        return;
    }

    let mut out = Vec::with_capacity(2048);
    out.extend_from_slice(b"=== Microfat Binary Info ===\nApp Name:          ");
    out.extend_from_slice(index.app_name());
    out.extend_from_slice(b"\nFormat Version:    v");
    push_u64(&mut out, u64::from(index.format_version()));
    out.extend_from_slice(b" (");
    out.extend_from_slice(diag.container_format.as_bytes());
    out.extend_from_slice(b")\nStub Engine:       rust-full\nTarget Platform:   ");
    out.extend_from_slice(index.target_os());
    out.push(b'/');
    out.extend_from_slice(index.target_arch());
    out.extend_from_slice(b"\nFat Binary Size:   ");
    push_u64(&mut out, fat_size);
    out.extend_from_slice(b" bytes\n");
    if diag.unique_block_count > 0 {
        out.extend_from_slice(b"Block Pool:        ");
        push_u64(&mut out, diag.unique_block_count as u64);
        out.extend_from_slice(b" unique blocks / ");
        push_u64(&mut out, diag.total_block_count as u64);
        out.extend_from_slice(b" total extents (");
        push_u64(&mut out, diag.deduplicated_block_count as u64);
        out.extend_from_slice(b" deduplicated, elffilter: ");
        out.extend_from_slice(diag.elffilter_version.as_bytes());
        out.extend_from_slice(b")\n");
    }
    if let Some((off, sz, _, sha)) = index.dict_summary() {
        if sz > 0 {
            out.extend_from_slice(b"Shared Dictionary: ");
            push_u64(&mut out, sz);
            out.extend_from_slice(b" bytes (offset ");
            push_u64(&mut out, off);
            out.extend_from_slice(b", sha256: ");
            out.extend_from_slice(&encode_hex_sha256(&sha)[..12]);
            out.extend_from_slice(b"...)\n");
        }
    }
    out.extend_from_slice(b"Host Platform:     linux/");
    out.extend_from_slice(host.expected_arch_bytes());
    out.extend_from_slice(b"\nHost CPU Level:    ");
    out.extend_from_slice(host_lvl);
    out.push(b'\n');
    if let Some(err_msg) = selection_err {
        out.extend_from_slice(b"Selected Variant:  unavailable\nSelection Error:   ");
        out.extend_from_slice(err_msg.as_bytes());
        out.push(b'\n');
    } else if let Some(s) = &selected_summary {
        out.extend_from_slice(b"Selected Variant:  ");
        out.extend_from_slice(s.level);
        out.extend_from_slice(b" (");
        push_u64(&mut out, s.uncompressed_size);
        out.extend_from_slice(b" bytes uncompressed)\n");
    }
    if let Some(pa) = policy_applied {
        out.extend_from_slice(b"Policy Applied:    ");
        out.extend_from_slice(pa.as_bytes());
        out.extend_from_slice(b" (");
        out.extend_from_slice(override_reason.unwrap_or(b""));
        out.extend_from_slice(b")\n");
    }

    out.extend_from_slice(b"Execution Policy:  ");
    out.extend_from_slice(requested_mode.as_bytes());
    if requested_mode == "auto" {
        out.extend_from_slice(b" (cache-first; sealed memfd on a cache miss)");
    }
    out.extend_from_slice(b"\nRuntime Tuning:    ");
    out.extend_from_slice(autotune_status.as_bytes());
    out.extend_from_slice(b" (CPU policy: ");
    out.extend_from_slice(if cpu_policy == CpuPolicy::Native {
        b"native"
    } else {
        b"static"
    });
    out.extend_from_slice(b")\n\nContainer Observations: ");
    out.extend_from_slice(if collected { b"collected" } else { b"unknown" });
    out.extend_from_slice(b" (cgroup v");
    push_u64(&mut out, cg_version.max(0) as u64);
    out.extend_from_slice(b")\n");
    for c in &candidates {
        out.extend_from_slice(b"Candidate [");
        out.extend_from_slice(c.exec_mode.as_bytes());
        out.extend_from_slice(b"] (retained: ");
        push_u64(&mut out, c.retained_bytes.max(0) as u64);
        out.extend_from_slice(b" B):\n");
        push_effective_env_text(&mut out, "GOMEMLIMIT", &c.env_gomemlimit);
        push_effective_env_text(&mut out, "GOMAXPROCS", &c.env_gomaxprocs);
        push_effective_env_text(&mut out, "GOGC", &c.env_gogc);
    }

    out.extend_from_slice(b"\nEmbedded Variants (");
    push_u64(&mut out, index.variant_count() as u64);
    out.extend_from_slice(b" total):\n");
    for i in 0..index.variant_count() {
        let v = index.variant_summary(i);
        let mark = if selected_summary
            .as_ref()
            .is_some_and(|s| s.level == v.level)
        {
            b'*'
        } else {
            b' '
        };
        out.push(b' ');
        out.push(mark);
        out.push(b' ');
        out.extend_from_slice(v.level);
        out.extend_from_slice(b" [");
        out.extend_from_slice(v.compression.as_bytes());
        out.extend_from_slice(b"] (offset: ");
        push_u64(&mut out, v.offset);
        out.extend_from_slice(b" | comp: ");
        push_u64(&mut out, v.compressed_size);
        out.extend_from_slice(b" B | uncomp: ");
        push_u64(&mut out, v.uncompressed_size);
        out.extend_from_slice(b" B | sha256: ");
        out.extend_from_slice(&encode_hex_sha256(&v.sha256)[..12]);
        out.extend_from_slice(b"...)\n");
    }
    out.extend_from_slice(b"\nFeatures Detected on Host:\n  ");
    for (i, feat) in features.iter().enumerate() {
        if i > 0 {
            out.extend_from_slice(b", ");
        }
        out.extend_from_slice(feat.as_bytes());
    }
    out.push(b'\n');
    write_stdout(&out);
}

fn push_effective_env_text(out: &mut Vec<u8>, name: &str, state: &EnvValueState) {
    out.extend_from_slice(b"  Effective ");
    out.extend_from_slice(name.as_bytes());
    if state.present {
        out.extend_from_slice(b": \"");
        push_json_escaped(out, &state.value);
        out.extend_from_slice(b"\" (");
        out.extend_from_slice(state.source.as_bytes());
        out.extend_from_slice(b")\n");
    } else {
        out.extend_from_slice(b": unset (Go runtime default)\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ratios_and_quotas_cleanly() {
        let mut out = Vec::new();
        push_ratio_bps(&mut out, 9000);
        assert_eq!(&out, b"0.9");
        out.clear();
        push_ratio_bps(&mut out, 8500);
        assert_eq!(&out, b"0.85");
        out.clear();
        push_quota(&mut out, 250_000, 100_000);
        assert_eq!(&out, b"2.5");
        out.clear();
        push_quota(&mut out, 200_000, 100_000);
        assert_eq!(&out, b"2");
    }
}
