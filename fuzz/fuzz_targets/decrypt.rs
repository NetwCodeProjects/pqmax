#![no_main]
#![forbid(unsafe_code)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = pqmax_core::fuzz::decrypt(data);
});
