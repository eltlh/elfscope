#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Safe, deterministic static inspection of executable file formats.

use object::{Object, ObjectSection, ObjectSymbol};
use serde::Serialize;
use std::collections::BTreeSet;
use thiserror::Error;

/// The current version of the JSON report schema.
pub const SCHEMA_VERSION: u32 = 1;

/// Default maximum input size accepted by [`inspect`].
pub const DEFAULT_MAX_INPUT_SIZE: usize = 512 * 1024 * 1024;
/// Default maximum number of sections summarized by [`inspect`].
pub const DEFAULT_MAX_SECTIONS: usize = 50_000;
/// Default maximum UTF-8 byte length of a section name.
pub const DEFAULT_MAX_SECTION_NAME_LENGTH: usize = 1024;

/// Resource limits applied while inspecting an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InspectOptions {
    /// Maximum input length in bytes.
    pub max_input_size: usize,
    /// Maximum number of sections to summarize.
    pub max_sections: usize,
    /// Maximum section-name length in bytes.
    pub max_section_name_length: usize,
    /// Maximum number of symbols inspected for symbol-based checks.
    pub max_symbols: usize,
}

impl Default for InspectOptions {
    fn default() -> Self {
        Self {
            max_input_size: DEFAULT_MAX_INPUT_SIZE,
            max_sections: DEFAULT_MAX_SECTIONS,
            max_section_name_length: DEFAULT_MAX_SECTION_NAME_LENGTH,
            max_symbols: 100_000,
        }
    }
}

/// Errors returned while inspecting or rendering a binary report.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// The input is malformed or cannot be parsed by the enabled format features.
    #[error("could not parse input: {0}")]
    Parse(String),
    /// The input format is not enabled in this build.
    #[error("unsupported file format or format feature is disabled")]
    UnsupportedFormat,
    /// A configured resource limit was exceeded.
    #[error("inspection limit exceeded: {0}")]
    LimitExceeded(&'static str),
    /// JSON serialization failed.
    #[error("could not serialize report: {0}")]
    Json(#[from] serde_json::Error),
}

/// A deterministic summary of one inspected ELF or PE file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct BinaryReport {
    /// JSON schema version.
    pub schema_version: u32,
    /// File format name, currently `ELF` or opt-in `PE`.
    pub format: String,
    /// Format class, such as `ELF64` or `PE32+`.
    pub class: String,
    /// Byte order used by the file.
    pub endianness: String,
    /// Architecture reported by the object parser.
    pub architecture: String,
    /// Entry point address or relative virtual address, as reported by the format parser.
    pub entry_point: u64,
    /// Sections sorted by name and then address.
    pub sections: Vec<SectionSummary>,
    /// Registered hardening check results, sorted by stable identifier.
    pub checks: Vec<CheckResult>,
}

/// A section's stable, format-neutral summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct SectionSummary {
    /// Section name, or an empty string if unavailable.
    pub name: String,
    /// Section virtual address.
    pub address: u64,
    /// Section size in bytes.
    pub size: u64,
}

/// Evidence status returned by a hardening check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CheckStatus {
    /// Evidence indicates the mitigation is enabled.
    Enabled,
    /// Evidence indicates the mitigation is disabled.
    Disabled,
    /// Some, but not all, expected protection is present.
    Partial,
    /// Available evidence is insufficient to decide.
    Unknown,
    /// The check does not apply to this file.
    NotApplicable,
}

/// Severity assigned to a check finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Low impact observation.
    Low,
    /// Moderate impact observation.
    Medium,
    /// High impact observation.
    High,
}

/// Deterministic result for one registered hardening check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct CheckResult {
    /// Stable check identifier such as `elf.nx`.
    pub id: &'static str,
    /// Human-readable check title.
    pub title: &'static str,
    /// Evidence-based status.
    pub status: CheckStatus,
    /// Severity assigned to a failing result.
    pub severity: Severity,
    /// Deterministic evidence summary.
    pub evidence: String,
    /// Relevant reference URLs.
    pub references: &'static [&'static str],
}

/// Stable metadata for a registered check, used by `list-checks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckInfo {
    /// Stable check identifier.
    pub id: &'static str,
    /// Human-readable title.
    pub title: &'static str,
    /// Severity assigned to a failing result.
    pub severity: Severity,
}

/// Return metadata for all checks implemented by this build.
pub fn list_checks() -> Vec<CheckInfo> {
    let mut checks = vec![
        CheckInfo {
            id: "elf.pie",
            title: "Position-independent executable",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "elf.nx",
            title: "Non-executable stack",
            severity: Severity::High,
        },
        CheckInfo {
            id: "elf.relro",
            title: "RELRO",
            severity: Severity::High,
        },
        CheckInfo {
            id: "elf.canary",
            title: "Stack canary",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "elf.fortify",
            title: "FORTIFY",
            severity: Severity::Low,
        },
        CheckInfo {
            id: "elf.cet.ibt",
            title: "CET indirect branch tracking",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "elf.cet.shstk",
            title: "CET shadow stack",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "elf.rpath",
            title: "RPATH",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "elf.runpath",
            title: "RUNPATH",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "elf.textrel",
            title: "Text relocations",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "elf.stripped",
            title: "Stripped symbols",
            severity: Severity::Info,
        },
        CheckInfo {
            id: "elf.static",
            title: "Static linking",
            severity: Severity::Info,
        },
    ];
    #[cfg(feature = "pe")]
    checks.extend([
        CheckInfo {
            id: "pe.aslr",
            title: "Address space layout randomization",
            severity: Severity::High,
        },
        CheckInfo {
            id: "pe.dep",
            title: "Data execution prevention",
            severity: Severity::High,
        },
        CheckInfo {
            id: "pe.cfg",
            title: "Control Flow Guard",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "pe.gs",
            title: "Stack cookie",
            severity: Severity::Medium,
        },
        CheckInfo {
            id: "pe.safeseh",
            title: "SafeSEH",
            severity: Severity::Low,
        },
        CheckInfo {
            id: "pe.highentropyva",
            title: "High entropy VA",
            severity: Severity::Low,
        },
        CheckInfo {
            id: "pe.signed_present",
            title: "Authenticode blob present",
            severity: Severity::Info,
        },
    ]);
    checks.sort_by_key(|check| check.id);
    checks
}

/// Return the stable set of checks for a parsed report.
pub fn checksec(report: &BinaryReport) -> Vec<CheckResult> {
    report.checks.clone()
}

/// Serialize check results as SARIF 2.1.0.
pub fn to_sarif(report: &BinaryReport, checks: &[CheckResult]) -> Result<String, Error> {
    let mut failing = checks
        .iter()
        .filter(|check| is_finding(check))
        .collect::<Vec<_>>();
    failing.sort_by_key(|check| check.id);
    let mut rule_ids = BTreeSet::new();
    let rules = failing
        .iter()
        .filter(|check| rule_ids.insert(check.id))
        .map(|check| {
            serde_json::json!({
                "id": format!("elfscope/{}", check.id),
                "name": check.title,
                "shortDescription": { "text": check.title },
            })
        })
        .collect::<Vec<_>>();
    let results = failing
        .iter()
        .map(|check| {
            let level = match check.severity {
                Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };
            serde_json::json!({
                "ruleId": format!("elfscope/{}", check.id),
                "level": level,
                "message": { "text": format!("{:?}: {}", check.status, check.evidence) },
                "properties": {
                    "check_id": check.id,
                    "status": check.status,
                    "severity": check.severity,
                    "evidence": check.evidence,
                }
            })
        })
        .collect::<Vec<_>>();
    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "elfscope", "version": env!("CARGO_PKG_VERSION"), "rules": rules } },
            "artifacts": [{ "location": { "uri": "binary" }, "properties": { "format": report.format } }],
            "results": results
        }]
    });
    Ok(serde_json::to_string(&sarif)?)
}

fn is_finding(check: &CheckResult) -> bool {
    if matches!(check.id, "elf.rpath" | "elf.runpath" | "elf.textrel") {
        return check.status == CheckStatus::Enabled;
    }
    !matches!(check.id, "elf.stripped" | "elf.static")
        && matches!(check.status, CheckStatus::Disabled | CheckStatus::Partial)
}

/// Parse supported executable bytes and return a compact, deterministic report.
///
/// ELF is enabled by default. PE parsing is available with the `pe` feature.
/// This function never opens files or executes the input.
pub fn inspect(bytes: &[u8], options: &InspectOptions) -> Result<BinaryReport, Error> {
    if bytes.len() > options.max_input_size {
        return Err(Error::LimitExceeded("input size"));
    }
    if bytes.starts_with(b"MZ") {
        #[cfg(feature = "pe")]
        {
            return inspect_pe(bytes, options);
        }
        #[cfg(not(feature = "pe"))]
        {
            return Err(Error::UnsupportedFormat);
        }
    }
    let file = object::File::parse(bytes).map_err(|error| Error::Parse(error.to_string()))?;
    if file.format() != object::BinaryFormat::Elf {
        return Err(Error::UnsupportedFormat);
    }

    let mut sections = Vec::new();
    for section in file.sections() {
        if sections.len() >= options.max_sections {
            return Err(Error::LimitExceeded("section count"));
        }
        let name = section
            .name()
            .map_err(|error| Error::Parse(error.to_string()))?;
        if name.len() > options.max_section_name_length {
            return Err(Error::LimitExceeded("section name length"));
        }
        sections.push(SectionSummary {
            name: name.to_owned(),
            address: section.address(),
            size: section.size(),
        });
    }
    sections.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then(left.address.cmp(&right.address))
    });
    let checks = build_elf_checks(bytes, &file, options)?;

    Ok(BinaryReport {
        schema_version: SCHEMA_VERSION,
        format: "ELF".to_owned(),
        class: if file.is_64() { "ELF64" } else { "ELF32" }.to_owned(),
        endianness: if file.is_little_endian() {
            "little"
        } else {
            "big"
        }
        .to_owned(),
        architecture: format!("{:?}", file.architecture()),
        entry_point: file.entry(),
        sections,
        checks,
    })
}

#[cfg(feature = "pe")]
fn inspect_pe(bytes: &[u8], options: &InspectOptions) -> Result<BinaryReport, Error> {
    let file = object::File::parse(bytes).map_err(|error| Error::Parse(error.to_string()))?;
    if file.format() != object::BinaryFormat::Pe {
        return Err(Error::Parse(
            "DOS signature does not contain a PE image".to_owned(),
        ));
    }
    let pe = parse_pe_evidence(bytes, options.max_sections)?;
    let mut sections = Vec::new();
    for section in file.sections() {
        if sections.len() >= options.max_sections {
            return Err(Error::LimitExceeded("section count"));
        }
        let name = section
            .name()
            .map_err(|error| Error::Parse(error.to_string()))?;
        if name.len() > options.max_section_name_length {
            return Err(Error::LimitExceeded("section name length"));
        }
        sections.push(SectionSummary {
            name: name.to_owned(),
            address: section.address(),
            size: section.size(),
        });
    }
    sections.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then(left.address.cmp(&right.address))
    });
    let mut checks = pe.checks;
    checks.sort_by_key(|check| check.id);
    Ok(BinaryReport {
        schema_version: SCHEMA_VERSION,
        format: "PE".to_owned(),
        class: if pe.is_64 { "PE32+" } else { "PE32" }.to_owned(),
        endianness: "little".to_owned(),
        architecture: format!("{:?}", file.architecture()),
        entry_point: file.entry(),
        sections,
        checks,
    })
}

#[derive(Debug, Default)]
struct ElfEvidence {
    file_type: u16,
    interpreter: bool,
    dynamic_segment: bool,
    executable_stack: Option<bool>,
    relro_segment: bool,
    bind_now: bool,
    pie_flag: bool,
    rpath: bool,
    runpath: bool,
    textrel: bool,
}

fn build_elf_checks<'data: 'file, 'file, F>(
    bytes: &'data [u8],
    file: &'file F,
    options: &InspectOptions,
) -> Result<Vec<CheckResult>, Error>
where
    F: Object<'data, 'file>,
{
    let raw = parse_elf_evidence(bytes, options.max_sections)?;
    let is_x86 = matches!(
        file.architecture(),
        object::Architecture::I386 | object::Architecture::X86_64
    );
    let mut has_canary = false;
    let mut has_fortify = false;
    let mut symbol_count = 0_usize;
    for symbol in file.dynamic_symbols() {
        symbol_count = symbol_count.saturating_add(1);
        if symbol_count > options.max_symbols {
            break;
        }
        if let Ok(name) = symbol.name() {
            has_canary |= name == "__stack_chk_fail" || name == "__stack_chk_guard";
            has_fortify |= name.ends_with("_chk");
        }
    }
    let symbols_complete = symbol_count <= options.max_symbols;
    let has_symtab = file.section_by_name(".symtab").is_some();
    let has_dynamic_symbols = file.dynamic_symbols().next().is_some();
    let stripped = !has_symtab;
    let (ibt, shstk, cet_evidence) = parse_cet_properties(file, is_x86)?;

    let pie_status = match raw.file_type {
        object::elf::ET_EXEC => CheckStatus::Disabled,
        object::elf::ET_DYN if raw.pie_flag || file.entry() != 0 => CheckStatus::Enabled,
        object::elf::ET_DYN => CheckStatus::NotApplicable,
        _ => CheckStatus::Unknown,
    };
    let nx_status = if raw.file_type == object::elf::ET_REL {
        CheckStatus::NotApplicable
    } else {
        match raw.executable_stack {
            Some(false) => CheckStatus::Enabled,
            Some(true) => CheckStatus::Disabled,
            None => CheckStatus::Unknown,
        }
    };
    let relro_status = if raw.file_type == object::elf::ET_REL {
        CheckStatus::NotApplicable
    } else if !raw.relro_segment {
        CheckStatus::Disabled
    } else if raw.bind_now {
        CheckStatus::Enabled
    } else {
        CheckStatus::Partial
    };
    let canary_status = if has_canary {
        CheckStatus::Enabled
    } else if symbols_complete && has_dynamic_symbols && !stripped {
        CheckStatus::Disabled
    } else {
        CheckStatus::Unknown
    };
    let fortify_status = if has_fortify {
        CheckStatus::Enabled
    } else {
        CheckStatus::Unknown
    };
    let cet_status = |feature: Option<bool>| match (is_x86, feature) {
        (false, _) => CheckStatus::NotApplicable,
        (true, Some(true)) => CheckStatus::Enabled,
        (true, Some(false)) => CheckStatus::Disabled,
        (true, None) => CheckStatus::Unknown,
    };
    let static_status = match raw.file_type {
        object::elf::ET_EXEC if raw.interpreter => CheckStatus::Disabled,
        object::elf::ET_EXEC => CheckStatus::Enabled,
        object::elf::ET_DYN if raw.interpreter => CheckStatus::Disabled,
        object::elf::ET_DYN if file.entry() != 0 => CheckStatus::Enabled,
        object::elf::ET_DYN => CheckStatus::NotApplicable,
        _ => CheckStatus::NotApplicable,
    };
    let mut checks = vec![
        check(
            "elf.pie",
            "Position-independent executable",
            pie_status,
            Severity::Medium,
            format!(
                "ELF type {}, entry point 0x{:x}, DF_1_PIE={}",
                raw.file_type,
                file.entry(),
                raw.pie_flag
            ),
        ),
        check(
            "elf.nx",
            "Non-executable stack",
            nx_status,
            Severity::High,
            match raw.executable_stack {
                Some(true) => "PT_GNU_STACK has execute permission".to_owned(),
                Some(false) => "PT_GNU_STACK has no execute permission".to_owned(),
                None => "PT_GNU_STACK evidence is absent".to_owned(),
            },
        ),
        check(
            "elf.relro",
            "RELRO",
            relro_status,
            Severity::High,
            if raw.relro_segment {
                format!("PT_GNU_RELRO present; bind-now={}", raw.bind_now)
            } else {
                "PT_GNU_RELRO is absent".to_owned()
            },
        ),
        check(
            "elf.canary",
            "Stack canary",
            canary_status,
            Severity::Medium,
            if has_canary {
                "dynamic stack-check symbol found"
            } else if symbols_complete {
                "no dynamic stack-check symbol found"
            } else {
                "symbol limit reached before evidence was conclusive"
            }
            .to_owned(),
        ),
        check(
            "elf.fortify",
            "FORTIFY",
            fortify_status,
            Severity::Low,
            if has_fortify {
                "a fortified _chk symbol was found"
            } else {
                "no fortified _chk symbol found; absence is not proof fortification is disabled"
            }
            .to_owned(),
        ),
        check(
            "elf.cet.ibt",
            "CET indirect branch tracking",
            cet_status(ibt),
            Severity::Medium,
            cet_evidence.clone(),
        ),
        check(
            "elf.cet.shstk",
            "CET shadow stack",
            cet_status(shstk),
            Severity::Medium,
            cet_evidence,
        ),
        check(
            "elf.rpath",
            "RPATH",
            if raw.rpath {
                CheckStatus::Enabled
            } else {
                CheckStatus::Disabled
            },
            Severity::Medium,
            if raw.rpath {
                "DT_RPATH tag is present"
            } else {
                "DT_RPATH tag is absent"
            }
            .to_owned(),
        ),
        check(
            "elf.runpath",
            "RUNPATH",
            if raw.runpath {
                CheckStatus::Enabled
            } else {
                CheckStatus::Disabled
            },
            Severity::Medium,
            if raw.runpath {
                "DT_RUNPATH tag is present"
            } else {
                "DT_RUNPATH tag is absent"
            }
            .to_owned(),
        ),
        check(
            "elf.textrel",
            "Text relocations",
            if raw.textrel {
                CheckStatus::Enabled
            } else {
                CheckStatus::Disabled
            },
            Severity::Medium,
            if raw.textrel {
                "DT_TEXTREL tag is present"
            } else {
                "DT_TEXTREL tag is absent"
            }
            .to_owned(),
        ),
        check(
            "elf.stripped",
            "Stripped symbols",
            if stripped {
                CheckStatus::Enabled
            } else {
                CheckStatus::Disabled
            },
            Severity::Info,
            if stripped {
                ".symtab section is absent"
            } else {
                ".symtab section is present"
            }
            .to_owned(),
        ),
        check(
            "elf.static",
            "Static linking",
            static_status,
            Severity::Info,
            if !raw.interpreter && raw.dynamic_segment {
                "PT_INTERP is absent and PT_DYNAMIC is present; likely static PIE".to_owned()
            } else if !raw.interpreter {
                "PT_INTERP is absent".to_owned()
            } else {
                "PT_INTERP is present".to_owned()
            },
        ),
    ];
    checks.sort_by_key(|result| result.id);
    Ok(checks)
}

fn check(
    id: &'static str,
    title: &'static str,
    status: CheckStatus,
    severity: Severity,
    evidence: String,
) -> CheckResult {
    CheckResult {
        id,
        title,
        status,
        severity,
        evidence,
        references: references_for(id),
    }
}

fn references_for(id: &str) -> &'static [&'static str] {
    const GABI_HEADER: &[&str] =
        &["https://refspecs.linuxfoundation.org/elf/gabi4+/ch4.eheader.html"];
    const GABI_PROGRAM: &[&str] =
        &["https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.pheader.html"];
    const GABI_DYNAMIC: &[&str] =
        &["https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.dynamic.html"];
    const GCC: &[&str] = &["https://gcc.gnu.org/onlinedocs/gcc/Instrumentation-Options.html"];
    const FORTIFY: &[&str] =
        &["https://sourceware.org/glibc/manual/latest/html_node/Source-Fortification.html"];
    const GNU_PROPERTY: &[&str] = &["https://sourceware.org/binutils/docs/ld/Properties.html"];
    const GNU_STRIP: &[&str] = &["https://sourceware.org/binutils/docs/binutils/strip.html"];
    const PE_FORMAT: &[&str] = &["https://learn.microsoft.com/windows/win32/debug/pe-format"];
    match id {
        "elf.pie" => GABI_HEADER,
        "elf.nx" | "elf.relro" | "elf.static" => GABI_PROGRAM,
        "elf.canary" => GCC,
        "elf.fortify" => FORTIFY,
        "elf.cet.ibt" | "elf.cet.shstk" => GNU_PROPERTY,
        "elf.rpath" | "elf.runpath" | "elf.textrel" => GABI_DYNAMIC,
        "elf.stripped" => GNU_STRIP,
        "pe.gs" => &["https://learn.microsoft.com/cpp/build/reference/gs-buffer-security-check"],
        "pe.safeseh" => &["https://learn.microsoft.com/cpp/build/reference/safeseh-image-has-safe-exception-handlers"],
        "pe.aslr" | "pe.dep" | "pe.cfg" | "pe.highentropyva" | "pe.signed_present" => PE_FORMAT,
        _ => &[],
    }
}

fn parse_elf_evidence(bytes: &[u8], max_entries: usize) -> Result<ElfEvidence, Error> {
    if bytes.len() < 16 || &bytes[..4] != b"\x7fELF" {
        return Err(Error::Parse("missing ELF identification header".to_owned()));
    }
    let is_64 = match bytes[4] {
        1 => false,
        2 => true,
        _ => return Err(Error::Parse("unsupported ELF class".to_owned())),
    };
    let little = match bytes[5] {
        1 => true,
        2 => false,
        _ => return Err(Error::Parse("unsupported ELF byte order".to_owned())),
    };
    let file_type = read_u16(bytes, 16, little)?;
    let (phoff_at, phentsize_at, phnum_at, word_size) = if is_64 {
        (32, 54, 56, 8)
    } else {
        (28, 42, 44, 4)
    };
    let phoff = read_word(bytes, phoff_at, word_size, little)?;
    let phentsize = usize::from(read_u16(bytes, phentsize_at, little)?);
    let phnum = usize::from(read_u16(bytes, phnum_at, little)?);
    if phnum > max_entries {
        return Err(Error::LimitExceeded("program header count"));
    }
    let min_ph_size = if is_64 { 56 } else { 32 };
    if phnum > 0 && phentsize < min_ph_size {
        return Err(Error::Parse("program header entry is too small".to_owned()));
    }
    let table_size = phentsize
        .checked_mul(phnum)
        .ok_or(Error::LimitExceeded("program header table size"))?;
    let table_start =
        usize::try_from(phoff).map_err(|_| Error::LimitExceeded("program header offset"))?;
    checked_range(bytes, table_start, table_size)?;
    let mut evidence = ElfEvidence {
        file_type,
        ..ElfEvidence::default()
    };
    let mut dynamic_ranges = Vec::new();
    for index in 0..phnum {
        let base = table_start
            .checked_add(
                index
                    .checked_mul(phentsize)
                    .ok_or(Error::LimitExceeded("program header offset"))?,
            )
            .ok_or(Error::LimitExceeded("program header offset"))?;
        let p_type = read_u32(bytes, base, little)?;
        let (flags_at, offset_at, filesz_at) = if is_64 {
            (base + 4, base + 8, base + 32)
        } else {
            (base + 24, base + 4, base + 16)
        };
        let flags = read_u32(bytes, flags_at, little)?;
        let offset = usize::try_from(read_word(bytes, offset_at, word_size, little)?)
            .map_err(|_| Error::LimitExceeded("segment offset"))?;
        let filesz = usize::try_from(read_word(bytes, filesz_at, word_size, little)?)
            .map_err(|_| Error::LimitExceeded("segment size"))?;
        if p_type != object::elf::PT_NULL {
            checked_range(bytes, offset, filesz)?;
        }
        match p_type {
            object::elf::PT_INTERP => evidence.interpreter = true,
            object::elf::PT_DYNAMIC => {
                evidence.dynamic_segment = true;
                dynamic_ranges.push((offset, filesz));
            }
            object::elf::PT_GNU_STACK => {
                evidence.executable_stack = Some(flags & object::elf::PF_X != 0)
            }
            object::elf::PT_GNU_RELRO => evidence.relro_segment = true,
            _ => {}
        }
    }
    let dyn_entry_size = if is_64 { 16 } else { 8 };
    let mut entries_seen = 0_usize;
    for (offset, size) in dynamic_ranges {
        if size % dyn_entry_size != 0 {
            return Err(Error::Parse("truncated dynamic table".to_owned()));
        }
        for index in 0..(size / dyn_entry_size) {
            entries_seen = entries_seen
                .checked_add(1)
                .ok_or(Error::LimitExceeded("dynamic entries"))?;
            if entries_seen > max_entries {
                return Err(Error::LimitExceeded("dynamic entries"));
            }
            let base = offset
                .checked_add(
                    index
                        .checked_mul(dyn_entry_size)
                        .ok_or(Error::LimitExceeded("dynamic table offset"))?,
                )
                .ok_or(Error::LimitExceeded("dynamic table offset"))?;
            let tag = read_word(bytes, base, word_size, little)? as u32;
            let value = read_word(bytes, base + word_size, word_size, little)?;
            match tag {
                object::elf::DT_NULL => break,
                object::elf::DT_RPATH => evidence.rpath = true,
                object::elf::DT_RUNPATH => evidence.runpath = true,
                object::elf::DT_TEXTREL => evidence.textrel = true,
                object::elf::DT_BIND_NOW => evidence.bind_now = true,
                object::elf::DT_FLAGS if value & u64::from(object::elf::DF_BIND_NOW) != 0 => {
                    evidence.bind_now = true
                }
                0x6fff_fffb => {
                    evidence.bind_now |= value & 1 != 0;
                    evidence.pie_flag |= value & u64::from(object::elf::DF_1_PIE) != 0;
                }
                _ => {}
            }
        }
    }
    Ok(evidence)
}

fn read_u16(bytes: &[u8], offset: usize, little: bool) -> Result<u16, Error> {
    let raw: [u8; 2] = checked_range(bytes, offset, 2)?
        .try_into()
        .map_err(|_| Error::Parse("truncated integer".to_owned()))?;
    Ok(if little {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

fn read_u32(bytes: &[u8], offset: usize, little: bool) -> Result<u32, Error> {
    let raw: [u8; 4] = checked_range(bytes, offset, 4)?
        .try_into()
        .map_err(|_| Error::Parse("truncated integer".to_owned()))?;
    Ok(if little {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn read_u64(bytes: &[u8], offset: usize, little: bool) -> Result<u64, Error> {
    let raw: [u8; 8] = checked_range(bytes, offset, 8)?
        .try_into()
        .map_err(|_| Error::Parse("truncated integer".to_owned()))?;
    Ok(if little {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    })
}

fn read_word(bytes: &[u8], offset: usize, width: usize, little: bool) -> Result<u64, Error> {
    if width == 4 {
        Ok(u64::from(read_u32(bytes, offset, little)?))
    } else {
        read_u64(bytes, offset, little)
    }
}

fn checked_range(bytes: &[u8], start: usize, length: usize) -> Result<&[u8], Error> {
    let end = start
        .checked_add(length)
        .ok_or(Error::LimitExceeded("file range"))?;
    bytes
        .get(start..end)
        .ok_or_else(|| Error::Parse("file range is out of bounds".to_owned()))
}

fn parse_cet_properties<'data: 'file, 'file, F>(
    file: &'file F,
    is_x86: bool,
) -> Result<(Option<bool>, Option<bool>, String), Error>
where
    F: Object<'data, 'file>,
{
    if !is_x86 {
        return Ok((
            None,
            None,
            "CET checks apply only to x86 architectures".to_owned(),
        ));
    }
    let Some(section) = file.section_by_name(".note.gnu.property") else {
        return Ok((None, None, "GNU property note is absent".to_owned()));
    };
    let bytes = section
        .data()
        .map_err(|error| Error::Parse(error.to_string()))?;
    let little = file.is_little_endian();
    let property_alignment = if file.is_64() { 8 } else { 4 };
    let mut offset = 0_usize;
    let mut saw_gnu_property_note = false;
    let mut saw_x86_feature_property = false;
    let mut feature_bits = 0_u32;
    while offset < bytes.len() {
        if bytes.len() - offset < 12 {
            return Err(Error::Parse("truncated GNU note header".to_owned()));
        }
        let name_size = usize::try_from(read_u32(bytes, offset, little)?)
            .map_err(|_| Error::LimitExceeded("GNU note name size"))?;
        let desc_size = usize::try_from(read_u32(bytes, offset + 4, little)?)
            .map_err(|_| Error::LimitExceeded("GNU note descriptor size"))?;
        let note_type = read_u32(bytes, offset + 8, little)?;
        let name_start = offset
            .checked_add(12)
            .ok_or(Error::LimitExceeded("GNU note offset"))?;
        let name = checked_range(bytes, name_start, name_size)?;
        let desc_start = align_up(
            name_start
                .checked_add(name_size)
                .ok_or(Error::LimitExceeded("GNU note offset"))?,
            4,
        )?;
        let desc = checked_range(bytes, desc_start, desc_size)?;
        let next_note = align_up(
            desc_start
                .checked_add(desc_size)
                .ok_or(Error::LimitExceeded("GNU note offset"))?,
            4,
        )?;
        if name == b"GNU\0" && note_type == 5 {
            saw_gnu_property_note = true;
            let mut property_offset = 0_usize;
            while property_offset < desc.len() {
                if desc.len() - property_offset < 8 {
                    return Err(Error::Parse("truncated GNU property entry".to_owned()));
                }
                let property_type = read_u32(desc, property_offset, little)?;
                let data_size = usize::try_from(read_u32(desc, property_offset + 4, little)?)
                    .map_err(|_| Error::LimitExceeded("GNU property length"))?;
                let data_start = property_offset
                    .checked_add(8)
                    .ok_or(Error::LimitExceeded("GNU property offset"))?;
                let data = checked_range(desc, data_start, data_size)?;
                if property_type == 0xc000_0002 && data.len() >= 4 {
                    feature_bits = read_u32(data, 0, little)?;
                    saw_x86_feature_property = true;
                }
                property_offset = align_up(
                    data_start
                        .checked_add(data_size)
                        .ok_or(Error::LimitExceeded("GNU property offset"))?,
                    property_alignment,
                )?;
            }
        }
        if next_note <= offset {
            return Err(Error::Parse("invalid GNU note length".to_owned()));
        }
        offset = next_note;
    }
    if !saw_gnu_property_note {
        return Ok((
            None,
            None,
            "GNU property note contains no GNU property record".to_owned(),
        ));
    }
    let ibt = saw_x86_feature_property.then_some(feature_bits & 1 != 0);
    let shstk = saw_x86_feature_property.then_some(feature_bits & 2 != 0);
    let evidence = if saw_x86_feature_property {
        format!("GNU_PROPERTY_X86_FEATURE_1_AND=0x{feature_bits:x}")
    } else {
        "GNU property note has no x86 feature property".to_owned()
    };
    Ok((ibt, shstk, evidence))
}

#[cfg(feature = "pe")]
#[derive(Debug)]
struct PeSectionRaw {
    virtual_address: u32,
    raw_offset: u32,
    raw_size: u32,
}

#[cfg(feature = "pe")]
#[derive(Debug)]
struct PeEvidence {
    is_64: bool,
    checks: Vec<CheckResult>,
}

#[cfg(feature = "pe")]
fn parse_pe_evidence(bytes: &[u8], max_sections: usize) -> Result<PeEvidence, Error> {
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return Err(Error::Parse("truncated DOS header".to_owned()));
    }
    let nt_offset = usize::try_from(read_u32(bytes, 0x3c, true)?)
        .map_err(|_| Error::LimitExceeded("PE header offset"))?;
    if checked_range(bytes, nt_offset, 24)?[..4] != *b"PE\0\0" {
        return Err(Error::Parse("invalid PE signature".to_owned()));
    }
    let coff = nt_offset
        .checked_add(4)
        .ok_or(Error::LimitExceeded("PE header offset"))?;
    let machine = read_u16(bytes, coff, true)?;
    let section_count = usize::from(read_u16(bytes, coff + 2, true)?);
    if section_count > max_sections {
        return Err(Error::LimitExceeded("PE section count"));
    }
    let optional_size = usize::from(read_u16(bytes, coff + 16, true)?);
    let optional = coff
        .checked_add(20)
        .ok_or(Error::LimitExceeded("PE optional header offset"))?;
    checked_range(bytes, optional, optional_size)?;
    let magic = read_u16(bytes, optional, true)?;
    let (is_64, directories_offset, count_offset) = match magic {
        0x10b => (false, 96_usize, 92_usize),
        0x20b => (true, 112_usize, 108_usize),
        _ => return Err(Error::Parse("unsupported PE optional header".to_owned())),
    };
    let required_optional = if is_64 { 112 } else { 96 };
    if optional_size < required_optional {
        return Err(Error::Parse("truncated PE optional header".to_owned()));
    }
    let dll_characters = read_u16(bytes, optional + 70, true)?;
    let directory_count = read_u32(bytes, optional + count_offset, true)? as usize;
    let section_table = optional
        .checked_add(optional_size)
        .ok_or(Error::LimitExceeded("PE section table offset"))?;
    let section_table_len = section_count
        .checked_mul(40)
        .ok_or(Error::LimitExceeded("PE section table size"))?;
    checked_range(bytes, section_table, section_table_len)?;
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let base = section_table
            .checked_add(
                index
                    .checked_mul(40)
                    .ok_or(Error::LimitExceeded("PE section offset"))?,
            )
            .ok_or(Error::LimitExceeded("PE section offset"))?;
        sections.push(PeSectionRaw {
            virtual_address: read_u32(bytes, base + 12, true)?,
            raw_size: read_u32(bytes, base + 16, true)?,
            raw_offset: read_u32(bytes, base + 20, true)?,
        });
    }
    let read_directory = |index: usize| -> Result<Option<(u32, u32)>, Error> {
        if directory_count <= index {
            return Ok(None);
        }
        let relative = directories_offset
            .checked_add(
                index
                    .checked_mul(8)
                    .ok_or(Error::LimitExceeded("PE directory offset"))?,
            )
            .ok_or(Error::LimitExceeded("PE directory offset"))?;
        if relative + 8 > optional_size {
            return Err(Error::Parse(
                "PE data directory exceeds optional header".to_owned(),
            ));
        }
        Ok(Some((
            read_u32(bytes, optional + relative, true)?,
            read_u32(bytes, optional + relative + 4, true)?,
        )))
    };
    let certificate = read_directory(4)?;
    let signed_present = match certificate {
        Some((offset, size)) if offset != 0 && size != 0 => {
            checked_range(
                bytes,
                usize::try_from(offset).map_err(|_| Error::LimitExceeded("certificate offset"))?,
                usize::try_from(size).map_err(|_| Error::LimitExceeded("certificate size"))?,
            )?;
            true
        }
        _ => false,
    };
    let load_directory = read_directory(10)?;
    let load_config = match load_directory {
        Some((rva, size)) if rva != 0 && size >= 4 => {
            let offset = pe_rva_to_file(rva, size, &sections)
                .ok_or_else(|| Error::Parse("load configuration RVA is unmapped".to_owned()))?;
            let available = usize::try_from(size)
                .map_err(|_| Error::LimitExceeded("load configuration size"))?;
            let raw = checked_range(bytes, offset, available)?;
            let declared = usize::try_from(read_u32(raw, 0, true)?)
                .map_err(|_| Error::LimitExceeded("load configuration size"))?;
            Some(&raw[..declared.min(raw.len())])
        }
        _ => None,
    };
    let field_u32 = |data: &[u8], offset: usize| -> Result<Option<u32>, Error> {
        if offset
            .checked_add(4)
            .ok_or(Error::LimitExceeded("load configuration field"))?
            > data.len()
        {
            Ok(None)
        } else {
            Ok(Some(read_u32(data, offset, true)?))
        }
    };
    let field_word = |data: &[u8], offset: usize, width: usize| -> Result<Option<u64>, Error> {
        if offset
            .checked_add(width)
            .ok_or(Error::LimitExceeded("load configuration field"))?
            > data.len()
        {
            Ok(None)
        } else {
            Ok(Some(read_word(data, offset, width, true)?))
        }
    };
    let (cookie_offset, safeseh_table_offset, safeseh_count_offset, guard_flags_offset) = if is_64 {
        (88, None, None, 144)
    } else {
        (60, Some(64), Some(68), 88)
    };
    let cookie = load_config
        .as_ref()
        .map(|data| field_word(data, cookie_offset, if is_64 { 8 } else { 4 }))
        .transpose()?
        .flatten();
    let guard_flags = load_config
        .as_ref()
        .map(|data| field_u32(data, guard_flags_offset))
        .transpose()?
        .flatten();
    let safeseh = if machine != 0x14c {
        CheckStatus::NotApplicable
    } else if let (Some(data), Some(table_offset), Some(count_offset)) = (
        load_config.as_ref(),
        safeseh_table_offset,
        safeseh_count_offset,
    ) {
        match (
            field_u32(data, table_offset)?,
            field_u32(data, count_offset)?,
        ) {
            (Some(table), Some(count)) if table != 0 && count != 0 => CheckStatus::Enabled,
            (Some(_), Some(_)) => CheckStatus::Disabled,
            _ => CheckStatus::Unknown,
        }
    } else {
        CheckStatus::Unknown
    };
    let bool_status = |enabled: bool| {
        if enabled {
            CheckStatus::Enabled
        } else {
            CheckStatus::Disabled
        }
    };
    let checks = vec![
        check(
            "pe.aslr",
            "Address space layout randomization",
            bool_status(dll_characters & 0x0040 != 0),
            Severity::High,
            format!("DYNAMIC_BASE={}", dll_characters & 0x0040 != 0),
        ),
        check(
            "pe.dep",
            "Data execution prevention",
            bool_status(dll_characters & 0x0100 != 0),
            Severity::High,
            format!("NX_COMPAT={}", dll_characters & 0x0100 != 0),
        ),
        check(
            "pe.cfg",
            "Control Flow Guard",
            guard_flags
                .map(|flags| bool_status(flags & 0x100 != 0))
                .unwrap_or(CheckStatus::Unknown),
            Severity::Medium,
            guard_flags
                .map(|flags| format!("GuardFlags=0x{flags:x}"))
                .unwrap_or_else(|| "load configuration GuardFlags are unavailable".to_owned()),
        ),
        check(
            "pe.gs",
            "Stack cookie",
            cookie
                .map(|cookie| bool_status(cookie != 0))
                .unwrap_or(CheckStatus::Unknown),
            Severity::Medium,
            cookie
                .map(|cookie| format!("SecurityCookie RVA=0x{cookie:x}"))
                .unwrap_or_else(|| "load configuration security cookie is unavailable".to_owned()),
        ),
        check(
            "pe.safeseh",
            "SafeSEH",
            safeseh,
            Severity::Low,
            format!(
                "machine=0x{machine:x}; load configuration table evidence {}",
                if safeseh == CheckStatus::Enabled {
                    "present"
                } else {
                    "absent or unavailable"
                }
            ),
        ),
        check(
            "pe.highentropyva",
            "High entropy VA",
            if !is_64 {
                CheckStatus::NotApplicable
            } else {
                bool_status(dll_characters & 0x0020 != 0)
            },
            Severity::Low,
            format!(
                "PE32+={is_64}; HIGH_ENTROPY_VA={}",
                dll_characters & 0x0020 != 0
            ),
        ),
        check(
            "pe.signed_present",
            "Authenticode blob present",
            bool_status(signed_present),
            Severity::Info,
            if signed_present {
                "certificate directory points to an in-file Authenticode blob; signature verification was not performed".to_owned()
            } else {
                "certificate directory does not identify an Authenticode blob".to_owned()
            },
        ),
    ];
    Ok(PeEvidence { is_64, checks })
}

#[cfg(feature = "pe")]
fn pe_rva_to_file(rva: u32, size: u32, sections: &[PeSectionRaw]) -> Option<usize> {
    for section in sections {
        let Some(delta) = rva.checked_sub(section.virtual_address) else {
            continue;
        };
        if delta < section.raw_size && size <= section.raw_size - delta {
            return usize::try_from(section.raw_offset.checked_add(delta)?).ok();
        }
    }
    None
}

fn align_up(value: usize, alignment: usize) -> Result<usize, Error> {
    let adjustment = alignment
        .checked_sub(1)
        .ok_or(Error::LimitExceeded("alignment"))?;
    value
        .checked_add(adjustment)
        .map(|rounded| rounded & !adjustment)
        .ok_or(Error::LimitExceeded("alignment"))
}

/// Serialize a report as compact JSON.
pub fn to_json(report: &BinaryReport) -> Result<String, Error> {
    Ok(serde_json::to_string(report)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncated_input_without_panicking() {
        for input in [&[][..], b"\x7fELF".as_slice(), &[0; 16][..]] {
            assert!(inspect(input, &InspectOptions::default()).is_err());
        }
    }

    #[test]
    fn bounded_pseudorandom_inputs_never_panic() {
        let options = InspectOptions {
            max_input_size: 4096,
            max_sections: 128,
            max_section_name_length: 256,
            max_symbols: 128,
        };
        let mut state = 0x1234_5678_u32;
        for case in 0..512_usize {
            let length = case % 257;
            let mut bytes = Vec::with_capacity(length);
            for _ in 0..length {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                bytes.push((state >> 24) as u8);
            }
            if case % 3 == 0 && length >= 4 {
                bytes[..4].copy_from_slice(b"\x7fELF");
            }
            #[cfg(feature = "pe")]
            if case % 3 == 1 && length >= 2 {
                bytes[..2].copy_from_slice(b"MZ");
            }
            let _ = inspect(&bytes, &options);
        }
    }

    #[test]
    fn inspects_minimal_elf64_header() {
        let mut bytes = vec![0_u8; 64];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&object::elf::ET_EXEC.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        let report =
            inspect(&bytes, &InspectOptions::default()).expect("minimal ELF header should parse");
        assert_eq!(report.format, "ELF");
        assert_eq!(report.class, "ELF64");
        assert_eq!(report.endianness, "little");
        assert_eq!(report.entry_point, 0);
        assert!(report.sections.is_empty());
        let checks = checksec(&report);
        assert_eq!(checks.len(), 12);
        assert!(checks.windows(2).all(|pair| pair[0].id < pair[1].id));
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.nx")
                .unwrap()
                .status,
            CheckStatus::Unknown
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.relro")
                .unwrap()
                .status,
            CheckStatus::Disabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.pie")
                .unwrap()
                .status,
            CheckStatus::Disabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.canary")
                .unwrap()
                .status,
            CheckStatus::Unknown
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.fortify")
                .unwrap()
                .status,
            CheckStatus::Unknown
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.static")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert!(checks.iter().all(|check| !check.references.is_empty()));
        let sarif: serde_json::Value =
            serde_json::from_str(&to_sarif(&report, &checks).unwrap()).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "elfscope");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap();
        assert!(!results.is_empty());
        assert_eq!(results.len(), rules.len());
        assert!(results.iter().all(|result| {
            result["properties"].get("status").is_some()
                && result["properties"].get("evidence").is_some()
                && result["message"]["text"].as_str().unwrap().contains(':')
        }));
    }

    #[test]
    fn reads_program_headers_and_dynamic_tags_for_hardening_checks() {
        let mut bytes = vec![0_u8; 64 + 3 * 56 + 5 * 16];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16..18].copy_from_slice(&object::elf::ET_DYN.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x400000_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&3_u16.to_le_bytes());
        let stack = 64;
        bytes[stack..stack + 4].copy_from_slice(&object::elf::PT_GNU_STACK.to_le_bytes());
        bytes[stack + 4..stack + 8].copy_from_slice(&6_u32.to_le_bytes());
        let relro = 64 + 56;
        bytes[relro..relro + 4].copy_from_slice(&object::elf::PT_GNU_RELRO.to_le_bytes());
        bytes[relro + 4..relro + 8].copy_from_slice(&4_u32.to_le_bytes());
        let dynamic = 64 + 2 * 56;
        bytes[dynamic..dynamic + 4].copy_from_slice(&object::elf::PT_DYNAMIC.to_le_bytes());
        bytes[dynamic + 4..dynamic + 8].copy_from_slice(&6_u32.to_le_bytes());
        bytes[dynamic + 8..dynamic + 16].copy_from_slice(&232_u64.to_le_bytes());
        bytes[dynamic + 32..dynamic + 40].copy_from_slice(&80_u64.to_le_bytes());
        for (index, tag) in [
            object::elf::DT_RPATH,
            object::elf::DT_RUNPATH,
            object::elf::DT_TEXTREL,
        ]
        .into_iter()
        .enumerate()
        {
            let entry = 232 + index * 16;
            bytes[entry..entry + 8].copy_from_slice(&i64::from(tag).to_le_bytes());
        }
        let flags_entry = 232 + 3 * 16;
        bytes[flags_entry..flags_entry + 8].copy_from_slice(&0x6fff_fffb_i64.to_le_bytes());
        bytes[flags_entry + 8..flags_entry + 16].copy_from_slice(&0x0800_0001_u64.to_le_bytes());
        let end = 232 + 4 * 16;
        bytes[end..end + 8].copy_from_slice(&0_i64.to_le_bytes());
        let report = inspect(&bytes, &InspectOptions::default()).expect("bounded ELF should parse");
        let checks = checksec(&report);
        let status = |id| {
            checks
                .iter()
                .find(|check| check.id == id)
                .expect("registered check")
                .status
        };
        assert_eq!(status("elf.pie"), CheckStatus::Enabled);
        assert_eq!(status("elf.nx"), CheckStatus::Enabled);
        assert_eq!(status("elf.relro"), CheckStatus::Enabled);
        assert_eq!(status("elf.rpath"), CheckStatus::Enabled);
        assert_eq!(status("elf.runpath"), CheckStatus::Enabled);
        assert_eq!(status("elf.textrel"), CheckStatus::Enabled);

        let partial_relro_offset = 232 + 3 * 16;
        bytes[partial_relro_offset..partial_relro_offset + 8].copy_from_slice(&0_i64.to_le_bytes());
        let partial =
            inspect(&bytes, &InspectOptions::default()).expect("partial RELRO ELF should parse");
        assert_eq!(
            checksec(&partial)
                .iter()
                .find(|check| check.id == "elf.relro")
                .unwrap()
                .status,
            CheckStatus::Partial
        );
    }

    #[test]
    fn reads_cet_feature_bits_from_gnu_property_note() {
        let mut bytes = vec![0_u8; 320];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&3_u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&2_u16.to_le_bytes());
        let note = 256;
        bytes[note..note + 4].copy_from_slice(&4_u32.to_le_bytes());
        bytes[note + 4..note + 8].copy_from_slice(&16_u32.to_le_bytes());
        bytes[note + 8..note + 12].copy_from_slice(&5_u32.to_le_bytes());
        bytes[note + 12..note + 16].copy_from_slice(b"GNU\0");
        bytes[note + 16..note + 20].copy_from_slice(&0xc000_0002_u32.to_le_bytes());
        bytes[note + 20..note + 24].copy_from_slice(&4_u32.to_le_bytes());
        bytes[note + 24..note + 28].copy_from_slice(&1_u32.to_le_bytes());
        let names = b"\0.note.gnu.property\0.shstrtab\0";
        bytes[288..288 + names.len()].copy_from_slice(names);
        let property = 64 + 64;
        bytes[property..property + 4].copy_from_slice(&1_u32.to_le_bytes());
        bytes[property + 4..property + 8].copy_from_slice(&7_u32.to_le_bytes());
        bytes[property + 24..property + 32].copy_from_slice(&256_u64.to_le_bytes());
        bytes[property + 32..property + 40].copy_from_slice(&32_u64.to_le_bytes());
        bytes[property + 48..property + 56].copy_from_slice(&4_u64.to_le_bytes());
        let names_header = 64 + 2 * 64;
        bytes[names_header..names_header + 4].copy_from_slice(&20_u32.to_le_bytes());
        bytes[names_header + 4..names_header + 8].copy_from_slice(&3_u32.to_le_bytes());
        bytes[names_header + 24..names_header + 32].copy_from_slice(&288_u64.to_le_bytes());
        bytes[names_header + 32..names_header + 40]
            .copy_from_slice(&(names.len() as u64).to_le_bytes());
        let report =
            inspect(&bytes, &InspectOptions::default()).expect("GNU property note should parse");
        let checks = checksec(&report);
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.cet.ibt")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.cet.shstk")
                .unwrap()
                .status,
            CheckStatus::Disabled
        );
    }

    #[test]
    fn identifies_dynamic_canary_and_fortify_symbols() {
        let report = inspect(
            &elf_with_dynamic_security_symbols(),
            &InspectOptions::default(),
        )
        .expect("dynamic symbol table should parse");
        let checks = checksec(&report);
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.canary")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "elf.fortify")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
    }

    fn elf_with_dynamic_security_symbols() -> Vec<u8> {
        let dynstr = b"\0__stack_chk_fail\0__memcpy_chk\0";
        let shstr = b"\0.dynstr\0.dynsym\0.shstrtab\0";
        let stack_name = dynstr
            .windows(b"__stack_chk_fail".len())
            .position(|part| part == b"__stack_chk_fail")
            .unwrap() as u32;
        let fortify_name = dynstr
            .windows(b"__memcpy_chk".len())
            .position(|part| part == b"__memcpy_chk")
            .unwrap() as u32;
        let mut bytes = vec![0_u8; 704];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&448_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&4_u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&3_u16.to_le_bytes());
        bytes[256..256 + dynstr.len()].copy_from_slice(dynstr);
        for (index, name_offset) in [0, stack_name, fortify_name].into_iter().enumerate() {
            let symbol = 296 + index * 24;
            bytes[symbol..symbol + 4].copy_from_slice(&name_offset.to_le_bytes());
            if index != 0 {
                bytes[symbol + 4] = 0x12;
            }
        }
        bytes[368..368 + shstr.len()].copy_from_slice(shstr);
        let dynstr_section = 512;
        bytes[dynstr_section..dynstr_section + 4].copy_from_slice(&1_u32.to_le_bytes());
        bytes[dynstr_section + 4..dynstr_section + 8].copy_from_slice(&3_u32.to_le_bytes());
        bytes[dynstr_section + 24..dynstr_section + 32].copy_from_slice(&256_u64.to_le_bytes());
        bytes[dynstr_section + 32..dynstr_section + 40]
            .copy_from_slice(&(dynstr.len() as u64).to_le_bytes());
        bytes[dynstr_section + 48..dynstr_section + 56].copy_from_slice(&1_u64.to_le_bytes());
        let dynsym_section = 576;
        bytes[dynsym_section..dynsym_section + 4].copy_from_slice(&9_u32.to_le_bytes());
        bytes[dynsym_section + 4..dynsym_section + 8].copy_from_slice(&11_u32.to_le_bytes());
        bytes[dynsym_section + 24..dynsym_section + 32].copy_from_slice(&296_u64.to_le_bytes());
        bytes[dynsym_section + 32..dynsym_section + 40].copy_from_slice(&72_u64.to_le_bytes());
        bytes[dynsym_section + 40..dynsym_section + 44].copy_from_slice(&1_u32.to_le_bytes());
        bytes[dynsym_section + 44..dynsym_section + 48].copy_from_slice(&1_u32.to_le_bytes());
        bytes[dynsym_section + 48..dynsym_section + 56].copy_from_slice(&8_u64.to_le_bytes());
        bytes[dynsym_section + 56..dynsym_section + 64].copy_from_slice(&24_u64.to_le_bytes());
        let shstr_section = 640;
        bytes[shstr_section..shstr_section + 4].copy_from_slice(&17_u32.to_le_bytes());
        bytes[shstr_section + 4..shstr_section + 8].copy_from_slice(&3_u32.to_le_bytes());
        bytes[shstr_section + 24..shstr_section + 32].copy_from_slice(&368_u64.to_le_bytes());
        bytes[shstr_section + 32..shstr_section + 40]
            .copy_from_slice(&(shstr.len() as u64).to_le_bytes());
        bytes[shstr_section + 48..shstr_section + 56].copy_from_slice(&1_u64.to_le_bytes());
        bytes
    }

    #[test]
    fn enforces_configured_input_limit_before_parsing() {
        let mut bytes = vec![0_u8; 64];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        let options = InspectOptions {
            max_input_size: 63,
            ..InspectOptions::default()
        };
        assert!(matches!(
            inspect(&bytes, &options),
            Err(Error::LimitExceeded("input size"))
        ));
    }

    #[test]
    fn enforces_configured_section_count_limit() {
        let mut bytes = vec![0_u8; 193];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&2_u16.to_le_bytes());
        bytes[132..136].copy_from_slice(&3_u32.to_le_bytes());
        bytes[152..160].copy_from_slice(&192_u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&1_u64.to_le_bytes());
        bytes[62..64].copy_from_slice(&1_u16.to_le_bytes());
        let options = InspectOptions {
            max_sections: 0,
            ..InspectOptions::default()
        };
        let result = inspect(&bytes, &options);
        assert!(
            matches!(&result, Err(Error::LimitExceeded("section count"))),
            "{result:?}"
        );
    }

    #[test]
    fn json_has_versioned_snake_case_fields() {
        let report = BinaryReport {
            schema_version: SCHEMA_VERSION,
            format: "ELF".to_owned(),
            class: "ELF64".to_owned(),
            endianness: "little".to_owned(),
            architecture: "X86_64".to_owned(),
            entry_point: 0,
            sections: Vec::new(),
            checks: Vec::new(),
        };
        let value: serde_json::Value = serde_json::from_str(&to_json(&report).unwrap()).unwrap();
        assert_eq!(value["schema_version"], SCHEMA_VERSION);
        assert!(value.get("entry_point").is_some());
    }

    #[cfg(feature = "pe")]
    #[test]
    fn parses_pe_header_and_reports_security_directory_presence() {
        let mut bytes = minimal_pe(true);
        bytes[88 + 70..88 + 72].copy_from_slice(&0x0160_u16.to_le_bytes());
        let report = inspect(&bytes, &InspectOptions::default()).expect("PE image should parse");
        assert_eq!(report.format, "PE");
        assert_eq!(report.class, "PE32+");
        let checks = checksec(&report);
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "pe.aslr")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "pe.highentropyva")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "pe.dep")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "pe.signed_present")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert!(checks
            .iter()
            .find(|check| check.id == "pe.signed_present")
            .unwrap()
            .evidence
            .contains("verification was not performed"));
        let unsigned = inspect(&minimal_pe(false), &InspectOptions::default())
            .expect("unsigned PE should parse");
        assert_eq!(
            checksec(&unsigned)
                .iter()
                .find(|check| check.id == "pe.signed_present")
                .unwrap()
                .status,
            CheckStatus::Disabled
        );
        assert_eq!(
            checksec(&unsigned)
                .iter()
                .find(|check| check.id == "pe.aslr")
                .unwrap()
                .status,
            CheckStatus::Disabled
        );
    }

    #[cfg(feature = "pe")]
    #[test]
    fn reads_pe_load_configuration_for_cfg_and_gs() {
        let protected = inspect(
            &pe_with_load_config(0x100, 0x1400_1500),
            &InspectOptions::default(),
        )
        .expect("PE load config should parse");
        let checks = checksec(&protected);
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "pe.cfg")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "pe.gs")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );

        let unprotected = inspect(&pe_with_load_config(0, 0), &InspectOptions::default())
            .expect("PE load config should parse");
        let checks = checksec(&unprotected);
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "pe.cfg")
                .unwrap()
                .status,
            CheckStatus::Disabled
        );
        assert_eq!(
            checks
                .iter()
                .find(|check| check.id == "pe.gs")
                .unwrap()
                .status,
            CheckStatus::Disabled
        );
    }

    #[cfg(feature = "pe")]
    #[test]
    fn reads_safeseh_table_presence_in_32_bit_load_configuration() {
        let protected = inspect(&pe32_with_safeseh(true), &InspectOptions::default())
            .expect("PE32 should parse");
        assert_eq!(
            checksec(&protected)
                .iter()
                .find(|check| check.id == "pe.safeseh")
                .unwrap()
                .status,
            CheckStatus::Enabled
        );
        assert_eq!(
            checksec(&protected)
                .iter()
                .find(|check| check.id == "pe.highentropyva")
                .unwrap()
                .status,
            CheckStatus::NotApplicable
        );
        let unprotected = inspect(&pe32_with_safeseh(false), &InspectOptions::default())
            .expect("PE32 should parse");
        assert_eq!(
            checksec(&unprotected)
                .iter()
                .find(|check| check.id == "pe.safeseh")
                .unwrap()
                .status,
            CheckStatus::Disabled
        );
    }

    #[cfg(feature = "pe")]
    fn pe32_with_safeseh(enabled: bool) -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&64_u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x14c_u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&1_u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&184_u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2_u16.to_le_bytes());
        let optional = 88;
        bytes[optional..optional + 2].copy_from_slice(&0x10b_u16.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 92..optional + 96].copy_from_slice(&11_u32.to_le_bytes());
        bytes[optional + 96 + 10 * 8..optional + 96 + 10 * 8 + 4]
            .copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 96 + 10 * 8 + 4..optional + 96 + 11 * 8]
            .copy_from_slice(&92_u32.to_le_bytes());
        let section = optional + 184;
        bytes[section..section + 6].copy_from_slice(b".rdata");
        bytes[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&92_u32.to_le_bytes());
        if enabled {
            bytes[0x200 + 64..0x200 + 68].copy_from_slice(&0x401234_u32.to_le_bytes());
            bytes[0x200 + 68..0x200 + 72].copy_from_slice(&1_u32.to_le_bytes());
        }
        bytes
    }

    #[cfg(feature = "pe")]
    fn pe_with_load_config(guard_flags: u32, cookie: u64) -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x400];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&64_u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&1_u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&200_u16.to_le_bytes());
        bytes[86..88].copy_from_slice(&2_u16.to_le_bytes());
        let optional = 88;
        bytes[optional..optional + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&11_u32.to_le_bytes());
        bytes[optional + 112 + 10 * 8..optional + 112 + 10 * 8 + 4]
            .copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + 112 + 10 * 8 + 4..optional + 112 + 11 * 8]
            .copy_from_slice(&148_u32.to_le_bytes());
        let section = optional + 200;
        bytes[section..section + 6].copy_from_slice(b".rdata");
        bytes[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 36..section + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&148_u32.to_le_bytes());
        bytes[0x200 + 88..0x200 + 96].copy_from_slice(&cookie.to_le_bytes());
        bytes[0x200 + 144..0x200 + 148].copy_from_slice(&guard_flags.to_le_bytes());
        bytes
    }

    #[cfg(feature = "pe")]
    fn minimal_pe(with_certificate: bool) -> Vec<u8> {
        let optional_size: u16 = if with_certificate { 152 } else { 112 };
        let mut bytes = vec![0_u8; if with_certificate { 248 } else { 200 }];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&64_u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&optional_size.to_le_bytes());
        bytes[86..88].copy_from_slice(&2_u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[88 + 108..88 + 112]
            .copy_from_slice(&(if with_certificate { 5_u32 } else { 0 }).to_le_bytes());
        if with_certificate {
            bytes[88 + 144..88 + 148].copy_from_slice(&240_u32.to_le_bytes());
            bytes[88 + 148..88 + 152].copy_from_slice(&8_u32.to_le_bytes());
        }
        bytes
    }
}
