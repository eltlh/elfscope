# Changelog

## Unreleased

### Added

- Reproducible compiler-built ELF and PE parser fixtures, cross-platform CI, MSRV coverage, and 60-second parser fuzz jobs.
- Initial Rust workspace with an I/O-free ELF summary library and bounded `inspect` CLI.
- ELF checksec results for PIE, NX, RELRO, canary, FORTIFY, CET IBT/SHSTK, RPATH, RUNPATH, TEXTREL, stripped status, and static linking.
- Deterministic JSON, SARIF 2.1.0, `checksec`, `list-checks`, check filtering, and fail-on threshold support.
- Opt-in experimental PE parsing and checks for ASLR, DEP, CFG, GS, SafeSEH, high-entropy VA, and Authenticode blob presence.
- Bounded `parse_elf` and `parse_pe` cargo-fuzz targets plus deterministic malformed-input smoke coverage.

### Fixed

- Pin `thiserror` to a release compatible with the declared Rust 1.74 MSRV, and avoid assuming compiler-dependent FORTIFY symbol evidence in fixture tests.
