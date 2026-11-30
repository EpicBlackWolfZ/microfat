#![no_main]

use libfuzzer_sys::fuzz_target;
use microfat_stub_core::elffilter::{transform_arm64, transform_x86_64};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let base_pos = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let payload = &data[4..];

    let mut x86_buf = payload.to_vec();
    transform_x86_64(&mut x86_buf, base_pos, true);
    transform_x86_64(&mut x86_buf, base_pos, false);
    assert_eq!(x86_buf.as_slice(), payload);

    let mut arm_buf = payload.to_vec();
    transform_arm64(&mut arm_buf, base_pos, true);
    transform_arm64(&mut arm_buf, base_pos, false);
    assert_eq!(arm_buf.as_slice(), payload);
});
