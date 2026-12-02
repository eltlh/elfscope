use std::{fs, process::Command};

#[test]
fn file_errors_use_stderr_and_exit_code_three() {
    let output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .args(["inspect", "/definitely/not/an/elfscope/input", "--json"])
        .output()
        .expect("CLI should start");

    assert_eq!(output.status.code(), Some(3));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn invalid_command_uses_exit_code_two() {
    let output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .arg("unknown")
        .output()
        .expect("CLI should start");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}

#[test]
fn subcommand_help_is_available() {
    let output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .args(["inspect", "--help"])
        .output()
        .expect("CLI should start");
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage: elfscope"));
}

#[test]
fn json_inspection_is_machine_readable_and_quiet_suppresses_prose() {
    let path = std::env::temp_dir().join(format!("elfscope-cli-test-{}", std::process::id()));
    let mut elf = vec![0_u8; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16..18].copy_from_slice(&2_u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    fs::write(&path, elf).expect("write generated test input");

    let json_output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .arg("inspect")
        .arg(&path)
        .arg("--json")
        .output()
        .expect("CLI should start");
    assert_eq!(json_output.status.code(), Some(0));
    assert!(json_output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&json_output.stdout).expect("valid JSON");
    assert_eq!(report["schema_version"], 1);
    assert!(report["checks"]
        .as_array()
        .is_some_and(|checks| checks.len() >= 12));

    let selected_output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .arg("inspect")
        .arg(&path)
        .args(["--json", "--checks", "elf.nx"])
        .output()
        .expect("CLI should start");
    let selected: serde_json::Value =
        serde_json::from_slice(&selected_output.stdout).expect("valid selected output");
    assert_eq!(selected["checks"].as_array().map(Vec::len), Some(1));

    let unknown_check = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .args(["checksec", "/missing", "--checks", "elf.nope"])
        .output()
        .expect("CLI should start");
    assert_eq!(unknown_check.status.code(), Some(2));

    let check_output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .arg("checksec")
        .arg(&path)
        .arg("--json")
        .output()
        .expect("CLI should start");
    assert_eq!(check_output.status.code(), Some(0));
    let checks: serde_json::Value =
        serde_json::from_slice(&check_output.stdout).expect("valid check JSON");
    assert!(checks["checks"]
        .as_array()
        .is_some_and(|checks| checks.iter().any(|check| check["id"] == "elf.nx")));

    let sarif_output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .arg("checksec")
        .arg(&path)
        .args(["--sarif", "--pretty"])
        .output()
        .expect("CLI should start");
    assert_eq!(sarif_output.status.code(), Some(0));
    let sarif: serde_json::Value =
        serde_json::from_slice(&sarif_output.stdout).expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(String::from_utf8_lossy(&sarif_output.stdout).contains("\n  \"version\""));

    let list_output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .args(["list-checks", "--json"])
        .output()
        .expect("CLI should start");
    assert_eq!(list_output.status.code(), Some(0));
    let check_list: serde_json::Value =
        serde_json::from_slice(&list_output.stdout).expect("valid list JSON");
    assert!(check_list["checks"]
        .as_array()
        .is_some_and(|checks| checks.len() >= 12));

    let policy_output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .arg("checksec")
        .arg(&path)
        .args(["--fail-on", "high"])
        .output()
        .expect("CLI should start");
    assert_eq!(policy_output.status.code(), Some(1));

    let quiet_output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .arg("inspect")
        .arg(&path)
        .arg("--quiet")
        .output()
        .expect("CLI should start");
    assert_eq!(quiet_output.status.code(), Some(0));
    assert!(quiet_output.stdout.is_empty());
    assert!(quiet_output.stderr.is_empty());

    let no_color = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .arg("inspect")
        .arg(&path)
        .arg("--no-color")
        .output()
        .expect("CLI should start");
    assert_eq!(no_color.status.code(), Some(0));
    assert!(!no_color.stdout.contains(&0x1b));
    fs::remove_file(path).expect("remove generated input");
}

#[cfg(feature = "pe")]
#[test]
fn optional_pe_feature_is_available_through_cli() {
    let path = std::env::temp_dir().join(format!("elfscope-pe-cli-test-{}", std::process::id()));
    let mut pe = vec![0_u8; 200];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&64_u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    pe[68..70].copy_from_slice(&0x8664_u16.to_le_bytes());
    pe[84..86].copy_from_slice(&112_u16.to_le_bytes());
    pe[86..88].copy_from_slice(&2_u16.to_le_bytes());
    pe[88..90].copy_from_slice(&0x20b_u16.to_le_bytes());
    fs::write(&path, pe).expect("write PE test input");

    let output = Command::new(env!("CARGO_BIN_EXE_elfscope"))
        .args(["checksec"])
        .arg(&path)
        .args(["--json"])
        .output()
        .expect("CLI should start");
    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(report["checks"][0]["id"], "pe.aslr");
    fs::remove_file(path).expect("remove generated PE input");
}
