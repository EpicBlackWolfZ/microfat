#![no_main]

use libfuzzer_sys::fuzz_target;
use microfat_stub_core::format::TRAILER_SIZE;
use microfat_stub_core::format_v3::{parse_and_select_v3_index_with_policy, parse_v3_trailer};
use microfat_stub_core::microarch::{HostCaps, SelectionPolicy};

fuzz_target!(|data: &[u8]| {
    if data.len() >= TRAILER_SIZE {
        let split = data.len() - TRAILER_SIZE;
        if let Ok(trailer) = <&[u8; TRAILER_SIZE]>::try_from(&data[split..]) {
            let _ = parse_v3_trailer(data.len() as u64, trailer);
        }
    }
    let idx_off = u64::try_from(data.len()).unwrap_or(u64::MAX).saturating_add(4096);
    let _ = parse_and_select_v3_index_with_policy(
        data,
        idx_off,
        b"amd64",
        HostCaps::Amd64(4),
        &SelectionPolicy::default_none(),
    );
    let _ = parse_and_select_v3_index_with_policy(
        data,
        idx_off,
        b"arm64",
        HostCaps::Arm64(0x10),
        &SelectionPolicy::default_none(),
    );
});
