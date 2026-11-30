//! Ultra-lean verified static `musl` minimal launcher stub profile.
//! Supports Format v2 execution, cgroup autotuning, sealed `memfd`, cache-first dispatch,
//! and refuses `--microfat:*` meta-commands fail-closed.
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(test), deny(clippy::undocumented_unsafe_blocks))]

#[cfg_attr(not(test), link(name = "c"))]
extern "C" {}

#[cfg(not(test))]
use microfat_stub_runtime::alloc_libc::LibcAllocator;
#[cfg(not(test))]
use microfat_stub_runtime::launcher::{run_launcher, StubProfile};
#[cfg(not(test))]
use microfat_stub_runtime::telemetry::fatal;

include!(concat!(env!("OUT_DIR"), "/provenance_note.rs"));

#[cfg(not(test))]
#[global_allocator]
static ALLOC: LibcAllocator = LibcAllocator;

#[cfg(not(test))]
#[panic_handler]
fn panic_handler(_info: &core::panic::PanicInfo<'_>) -> ! {
    fatal("internal panic")
}

/// Program entrypoint invoked by C runtime startup (`crt1.o`).
///
/// # Safety
/// Caller (`libc` C runtime) must pass a valid `argc` and NULL-terminated `argv` array.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "C" fn main(
    argc: core::ffi::c_int,
    argv: *const *const core::ffi::c_char,
) -> core::ffi::c_int {
    // SAFETY: C runtime startup supplies valid `argc` and NULL-terminated `argv`.
    unsafe { run_launcher(StubProfile::Minimal, argc, argv) }
}
