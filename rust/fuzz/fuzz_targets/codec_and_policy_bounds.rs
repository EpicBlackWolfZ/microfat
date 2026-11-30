#![no_main]

use libfuzzer_sys::fuzz_target;
use microfat_stub_core::cgroup::{
    parse_cgroup_v1_cpu_quota_and_period, parse_cgroup_v1_memory_bytes,
    parse_cgroup_v2_cpu_max, parse_cgroup_v2_memory_bytes, parse_proc_cgroup_slices,
};
use microfat_stub_core::codec_bounds::{
    compute_extraction_zstd_max_window, lz4_block_max_size, parse_zstd_window_descriptor,
    MAX_ZSTD_WINDOW,
};
use microfat_stub_core::microarch::HostCaps;
use microfat_stub_core::policy::{
    resolve_diag_mode_from, resolve_exec_mode_from, resolve_selection_policy_bounds,
};

fuzz_target!(|data: &[u8]| {
    if data.len() >= 2 {
        let _ = lz4_block_max_size(data[0]);
        if let Ok(win) = parse_zstd_window_descriptor(data[0], data[1]) {
            assert!(win <= MAX_ZSTD_WINDOW);
            let _ = compute_extraction_zstd_max_window(Some(win), None, 65536, 0, 0);
        }
    }
    let _ = parse_proc_cgroup_slices(data);
    let _ = parse_cgroup_v2_memory_bytes(data);
    let _ = parse_cgroup_v2_cpu_max(data);
    let _ = parse_cgroup_v1_memory_bytes(data);
    let _ = parse_cgroup_v1_cpu_quota_and_period(data, b"100000");

    let _ = resolve_exec_mode_from(Some(data));
    let _ = resolve_diag_mode_from(Some(data), Some(data));
    let _ = resolve_selection_policy_bounds(
        HostCaps::Amd64(4),
        Some(data),
        Some(data),
        Some(data),
        Some(data),
        Some(data),
        true,
    );
});
