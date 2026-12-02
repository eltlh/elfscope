#![no_main]

use elfscope_core::{inspect, InspectOptions};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.starts_with(b"\x7fELF") {
        let mut options = InspectOptions::default();
        options.max_input_size = 1024 * 1024;
        options.max_sections = 4096;
        options.max_section_name_length = 1024;
        options.max_symbols = 4096;
        let _ = inspect(data, &options);
    }
});
