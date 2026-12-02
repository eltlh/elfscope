# Parser fuzz targets

The `parse_elf` and `parse_pe` targets call the public parser with small resource limits. Run them with `cargo fuzz run parse_elf -- -max_total_time=60` and `cargo fuzz run parse_pe -- -max_total_time=60` after installing cargo-fuzz and its supported LLVM toolchain.

`libfuzzer-sys` is isolated to this fuzz workspace and is not linked into elfscope binaries. It provides the cargo-fuzz/libFuzzer harness; AFL++ or Honggfuzz would be alternatives. Its crate license is MIT OR Apache-2.0. Upstream maintenance status could not be checked in this offline environment.
