//! Minimal `GlobalAlloc` backed by `libc` malloc/calloc/realloc/posix_memalign/free
//! for `#![no_std]` `#![no_main]` static `musl` binaries.

use core::alloc::{GlobalAlloc, Layout};
use core::cmp;
use core::ptr;

pub struct LibcAllocator;

// SAFETY: All `GlobalAlloc` methods uphold size/alignment/zero-init/dealloc invariants via `libc` allocation APIs.
unsafe impl GlobalAlloc for LibcAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return ptr::NonNull::<u8>::dangling().as_ptr();
        }
        if layout.align() <= 16 {
            // SAFETY: `libc::malloc` satisfies alignment <= `max_align_t` (16B on x86_64/aarch64 musl).
            return unsafe { libc::malloc(layout.size()).cast::<u8>() };
        }
        let mut p: *mut libc::c_void = ptr::null_mut();
        let align = layout.align().max(core::mem::size_of::<usize>());
        // SAFETY: `p` is stack-allocated and `align` is a power of two >= pointer size.
        if unsafe { libc::posix_memalign(&mut p, align, layout.size()) } != 0 {
            return ptr::null_mut();
        }
        p.cast::<u8>()
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return ptr::NonNull::<u8>::dangling().as_ptr();
        }
        if layout.align() <= 16 {
            // SAFETY: `libc::calloc` returns zeroed storage aligned to at least 16 bytes.
            return unsafe { libc::calloc(1, layout.size()).cast::<u8>() };
        }
        // SAFETY: `self.alloc` returns a valid `layout.size()` block when non-null.
        let p = unsafe { self.alloc(layout) };
        if !p.is_null() {
            // SAFETY: `p` is valid for `layout.size()` writable bytes.
            unsafe { ptr::write_bytes(p, 0, layout.size()) };
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        // SAFETY: `ptr` originated from `malloc`/`calloc`/`posix_memalign`/`realloc`.
        unsafe { libc::free(ptr.cast()) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= 16 {
            // SAFETY: standard `libc::realloc` preserves prefix bytes up to `min(old, new)`.
            return unsafe { libc::realloc(ptr.cast(), new_size).cast::<u8>() };
        }
        let new_layout = match Layout::from_size_align(new_size, layout.align()) {
            Ok(l) => l,
            Err(_) => return ptr::null_mut(),
        };
        // SAFETY: allocates aligned destination, copies min prefix, and frees `ptr`.
        let new_ptr = unsafe { self.alloc(new_layout) };
        if !new_ptr.is_null() {
            let copy_len = cmp::min(layout.size(), new_size);
            // SAFETY: non-overlapping newly allocated block and live old block.
            unsafe {
                ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
                self.dealloc(ptr, layout);
            }
        }
        new_ptr
    }
}
