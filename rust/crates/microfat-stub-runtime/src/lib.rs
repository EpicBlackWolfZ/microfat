#![cfg_attr(not(test), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(test), deny(clippy::undocumented_unsafe_blocks))]

//! Shared `#![no_std]` + `alloc` Linux self-dispatch runtime for `microfat` native
//! launcher stubs (`microfat-stub-minimal` and `microfat-stub-full`).

extern crate alloc;

pub mod alloc_libc;
pub mod cache;
pub mod cgroup_linux;
pub mod cpuid;
pub mod env;
pub mod extract;
pub mod io;
pub mod launcher;
pub mod memfd;
pub mod privilege;
pub mod provenance;
pub mod sha256_hw;
pub mod telemetry;
pub mod v3_extract;
