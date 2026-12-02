use std::{fs, path::PathBuf};

use elfscope_core::{checksec, inspect, BinaryReport, CheckStatus, InspectOptions};

fn fixture(name: &str) -> Vec<u8> {
    let directory = std::env::var_os("ELFSCOPE_FIXTURE_DIR")
        .expect("fixture test requires ELFSCOPE_FIXTURE_DIR");
    fs::read(PathBuf::from(directory).join(name)).expect("fixture should have been built")
}

fn status(report: &BinaryReport, id: &str) -> CheckStatus {
    checksec(report)
        .into_iter()
        .find(|check| check.id == id)
        .unwrap_or_else(|| panic!("missing registered check {id}"))
        .status
}

#[test]
#[ignore = "run after building tests/fixtures with build.sh"]
fn compiler_built_elf_fixtures_cover_positive_and_negative_evidence() {
    let options = InspectOptions::default();
    let pie = inspect(&fixture("elf-pie"), &options).expect("PIE fixture should parse");
    assert_eq!(pie.format, "ELF");
    assert_eq!(status(&pie, "elf.pie"), CheckStatus::Enabled);
    assert_eq!(status(&pie, "elf.nx"), CheckStatus::Enabled);
    assert_eq!(status(&pie, "elf.relro"), CheckStatus::Enabled);
    assert_eq!(status(&pie, "elf.canary"), CheckStatus::Enabled);
    let non_pie = inspect(&fixture("elf-nopie"), &options).expect("non-PIE fixture should parse");
    assert_eq!(non_pie.format, "ELF");
    assert_eq!(status(&non_pie, "elf.pie"), CheckStatus::Disabled);
    assert_eq!(status(&non_pie, "elf.nx"), CheckStatus::Disabled);
    assert_eq!(status(&non_pie, "elf.relro"), CheckStatus::Disabled);
    assert_eq!(status(&non_pie, "elf.canary"), CheckStatus::Disabled);

    assert!(inspect(&fixture("elf-truncated"), &options).is_err());
}

#[cfg(feature = "pe")]
#[test]
#[ignore = "run after building tests/fixtures with build.sh"]
fn compiler_built_pe_fixture_covers_header_and_check_evidence() {
    let report =
        inspect(&fixture("pe64.exe"), &InspectOptions::default()).expect("PE fixture should parse");
    assert_eq!(report.format, "PE");
    assert_eq!(status(&report, "pe.aslr"), CheckStatus::Enabled);
    assert_eq!(status(&report, "pe.dep"), CheckStatus::Enabled);
    assert!(inspect(&fixture("pe-truncated.exe"), &InspectOptions::default()).is_err());
}
