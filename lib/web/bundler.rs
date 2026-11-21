#![no_std]

use core::ffi::c_char;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

// Satisfies references from precompiled core/compiler_builtins
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

const INDEX_HTML: &str = concat!(include_str!("index.html"), "\0");

#[repr(C)]
#[allow(non_snake_case)]
pub struct WebNamespace {
    pub IndexHTML: *const c_char,
}

// The pointer refers to static storage and is never mutated.
unsafe impl Sync for WebNamespace {}

#[no_mangle]
pub static Web: WebNamespace = WebNamespace {
    IndexHTML: INDEX_HTML.as_ptr().cast(),
};
