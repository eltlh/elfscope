# Architecture

The workspace separates byte parsing and the public report model (`elfscope-core`) from file access, command-line parsing, and terminal output (`elfscope-cli`). The core has no filesystem or process I/O and forbids unsafe Rust.

The parser uses the `object` crate for general format parsing and maps results into format-neutral summary structs. The ELF-specific security evidence parser reads bounded ELF header, program-header, dynamic-tag, and GNU property-note fields that `object` 0.27 does not expose through its format-neutral API. PE security flags use the optional-header, security-directory, and load-configuration records. Reports sort sections and checks by stable keys. `InspectOptions` caps input size, section count, section-name length, and symbols inspected; the CLI uses the 512 MiB default and bounds reads before passing bytes to the core.

`object` is used for format parsing so the project does not duplicate ELF layout rules in handwritten code. It is licensed under MIT OR Apache-2.0; a manual parser was the main alternative and would add more parser-specific security and maintenance burden. The dependency is configured with only its read and ELF parsing features to limit compiled functionality.

ELF is enabled by default. PE support is opt-in with the `pe` feature in both crates and remains experimental. ELF and PE checks use a shared `CheckResult` model. SARIF and CLI reporters consume the parsed report and check results without reparsing input bytes.
