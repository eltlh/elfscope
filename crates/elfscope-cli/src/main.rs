use std::{env, fs::File, io::Read, path::PathBuf, process::ExitCode};

use elfscope_core::{
    checksec, inspect, list_checks, to_sarif, BinaryReport, CheckResult, InspectOptions, Severity,
    DEFAULT_MAX_INPUT_SIZE, SCHEMA_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailOn {
    None,
    Low,
    Medium,
    High,
}

impl FailOn {
    fn reached(self, severity: Severity) -> bool {
        match self {
            Self::None => false,
            Self::Low => severity >= Severity::Low,
            Self::Medium => severity >= Severity::Medium,
            Self::High => severity >= Severity::High,
        }
    }
}

#[derive(Debug)]
enum Command {
    Inspect {
        file: PathBuf,
        checks: Vec<String>,
        output: OutputFormat,
        pretty: bool,
        quiet: bool,
        fail_on: FailOn,
    },
    Checksec {
        file: PathBuf,
        checks: Vec<String>,
        output: OutputFormat,
        pretty: bool,
        quiet: bool,
        fail_on: FailOn,
    },
    ListChecks {
        json: bool,
        pretty: bool,
    },
}

fn main() -> ExitCode {
    if let Some(code) = handle_help_or_version() {
        return code;
    }
    match parse_args(env::args_os().skip(1).collect()).and_then(run) {
        Ok(code) => ExitCode::from(code),
        Err((code, message)) => {
            eprintln!("elfscope: {message}");
            ExitCode::from(code)
        }
    }
}

fn run(command: Command) -> Result<u8, (u8, String)> {
    match command {
        Command::ListChecks { json, pretty } => {
            let checks = list_checks();
            if json {
                print_json(
                    &serde_json::json!({"schema_version": SCHEMA_VERSION, "checks": checks}),
                    pretty,
                )?;
            } else {
                for check in checks {
                    println!("{:<18} {:<6?} {}", check.id, check.severity, check.title);
                }
            }
            Ok(0)
        }
        Command::Inspect {
            file,
            checks: selected,
            output,
            pretty,
            quiet,
            fail_on,
        } => run_file(file, selected, output, pretty, quiet, fail_on, false),
        Command::Checksec {
            file,
            checks: selected,
            output,
            pretty,
            quiet,
            fail_on,
        } => run_file(file, selected, output, pretty, quiet, fail_on, true),
    }
}

fn run_file(
    file: PathBuf,
    selected: Vec<String>,
    output: OutputFormat,
    pretty: bool,
    quiet: bool,
    fail_on: FailOn,
    is_checksec: bool,
) -> Result<u8, (u8, String)> {
    let known_ids = list_checks()
        .into_iter()
        .map(|check| check.id)
        .collect::<std::collections::BTreeSet<_>>();
    for id in &selected {
        if !known_ids.contains(id.as_str()) {
            return Err((2, format!("unknown check id: {id}")));
        }
    }
    let mut report = read_report(&file)?;
    let all_checks = checksec(&report);
    let checks = select_checks(all_checks, &selected)?;
    report.checks = checks.clone();
    match output {
        OutputFormat::Json if is_checksec => print_json(
            &serde_json::json!({"schema_version": SCHEMA_VERSION, "checks": checks}),
            pretty,
        )?,
        OutputFormat::Json => print_json(&report, pretty)?,
        OutputFormat::Sarif => {
            let rendered = to_sarif(&report, &checks).map_err(internal_error)?;
            if pretty {
                let value: serde_json::Value =
                    serde_json::from_str(&rendered).map_err(internal_error)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&value).map_err(internal_error)?
                );
            } else {
                println!("{rendered}");
            }
        }
        OutputFormat::Human if is_checksec && !quiet => {
            for check in &checks {
                println!(
                    "{:<18} {:<14?} {:<6?} {}",
                    check.id, check.status, check.severity, check.evidence
                );
            }
        }
        OutputFormat::Human if !quiet => {
            print_report(&report);
            if is_checksec || !selected.is_empty() {
                print_check_results(&checks);
            }
        }
        OutputFormat::Human => {}
    }
    if checks
        .iter()
        .any(|check| is_finding(check) && fail_on.reached(check.severity))
    {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn is_finding(check: &CheckResult) -> bool {
    if matches!(check.id, "elf.rpath" | "elf.runpath" | "elf.textrel") {
        return matches!(check.status, elfscope_core::CheckStatus::Enabled);
    }
    !matches!(check.id, "elf.stripped" | "elf.static")
        && matches!(
            check.status,
            elfscope_core::CheckStatus::Disabled | elfscope_core::CheckStatus::Partial
        )
}

fn read_report(file: &PathBuf) -> Result<BinaryReport, (u8, String)> {
    let input = File::open(file).map_err(|error| (3, format!("{file:?}: {error}")))?;
    let mut bytes = Vec::new();
    input
        .take(DEFAULT_MAX_INPUT_SIZE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| (3, format!("{file:?}: {error}")))?;
    if bytes.len() > DEFAULT_MAX_INPUT_SIZE {
        return Err((3, format!("{file:?} exceeds the 512 MiB input limit")));
    }
    inspect(&bytes, &InspectOptions::default()).map_err(|error| (3, error.to_string()))
}

fn select_checks(
    checks: Vec<CheckResult>,
    selected: &[String],
) -> Result<Vec<CheckResult>, (u8, String)> {
    if selected.is_empty() {
        return Ok(checks);
    }
    let available = checks
        .iter()
        .map(|check| check.id)
        .collect::<std::collections::BTreeSet<_>>();
    for id in selected {
        if !available.contains(id.as_str()) {
            return Err((2, format!("unknown check id: {id}")));
        }
    }
    Ok(checks
        .into_iter()
        .filter(|check| selected.iter().any(|id| id == check.id))
        .collect())
}

fn print_report(report: &BinaryReport) {
    println!("Format:       {}", report.format);
    println!("Class:        {}", report.class);
    println!("Endianness:   {}", report.endianness);
    println!("Architecture: {}", report.architecture);
    println!("Entry point:  0x{:x}", report.entry_point);
    println!("Sections:     {}", report.sections.len());
}

fn print_check_results(checks: &[CheckResult]) {
    for check in checks {
        println!(
            "{:<18} {:<14?} {:<6?} {}",
            check.id, check.status, check.severity, check.evidence
        );
    }
}

fn print_json<T: serde::Serialize>(value: &T, pretty: bool) -> Result<(), (u8, String)> {
    let rendered = if pretty {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    }
    .map_err(internal_error)?;
    println!("{rendered}");
    Ok(())
}

fn internal_error(error: impl std::fmt::Display) -> (u8, String) {
    (
        4,
        format!("internal output error; please report this bug: {error}"),
    )
}

fn parse_args(args: Vec<std::ffi::OsString>) -> Result<Command, (u8, String)> {
    let mut args = args.into_iter();
    let command = args
        .next()
        .and_then(|arg| arg.into_string().ok())
        .ok_or_else(usage_error)?;
    if command == "list-checks" {
        let mut json = false;
        let mut pretty = false;
        for arg in args {
            match arg.to_str() {
                Some("--json") => json = true,
                Some("--pretty") => pretty = true,
                Some(value) => {
                    return Err((2, format!("unexpected list-checks argument: {value}")))
                }
                None => return Err((2, "invalid argument encoding".to_owned())),
            }
        }
        if pretty && !json {
            return Err((2, "--pretty requires --json".to_owned()));
        }
        return Ok(Command::ListChecks { json, pretty });
    }
    let is_inspect = command == "inspect";
    if !is_inspect && command != "checksec" {
        return Err(usage_error());
    }
    let mut file = None;
    let mut output = OutputFormat::Human;
    let mut pretty = false;
    let mut quiet = false;
    let mut fail_on = FailOn::None;
    let mut selected = Vec::new();
    let mut iter = args.peekable();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--json") => set_output(&mut output, OutputFormat::Json)?,
            Some("--sarif") => set_output(&mut output, OutputFormat::Sarif)?,
            Some("--pretty") => pretty = true,
            Some("--quiet") => quiet = true,
            Some("--no-color") => {}
            Some("--checks") => {
                let ids = iter
                    .next()
                    .ok_or_else(|| (2, "--checks requires a comma-separated ID list".to_owned()))?;
                let ids = ids
                    .to_str()
                    .ok_or_else(|| (2, "check IDs must be UTF-8".to_owned()))?;
                selected.extend(ids.split(',').map(str::to_owned));
            }
            Some("--fail-on") => {
                let value = iter
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .ok_or_else(|| {
                        (
                            2,
                            "--fail-on requires none, low, medium, or high".to_owned(),
                        )
                    })?;
                fail_on = match value.as_str() {
                    "none" => FailOn::None,
                    "low" => FailOn::Low,
                    "medium" => FailOn::Medium,
                    "high" => FailOn::High,
                    _ => return Err((2, format!("invalid --fail-on level: {value}"))),
                };
            }
            Some(value) if value.starts_with('-') => {
                return Err((2, format!("unknown option: {value}")))
            }
            _ if file.is_none() => file = Some(PathBuf::from(arg)),
            _ => return Err((2, "only one input file may be specified".to_owned())),
        }
    }
    if pretty && output == OutputFormat::Human {
        return Err((2, "--pretty requires --json or --sarif".to_owned()));
    }
    let file = file.ok_or_else(|| (2, "missing input file".to_owned()))?;
    if is_inspect {
        Ok(Command::Inspect {
            file,
            checks: selected,
            output,
            pretty,
            quiet,
            fail_on,
        })
    } else {
        Ok(Command::Checksec {
            file,
            checks: selected,
            output,
            pretty,
            quiet,
            fail_on,
        })
    }
}

fn set_output(current: &mut OutputFormat, next: OutputFormat) -> Result<(), (u8, String)> {
    if *current != OutputFormat::Human {
        return Err((2, "--json and --sarif are mutually exclusive".to_owned()));
    }
    *current = next;
    Ok(())
}

fn usage_error() -> (u8, String) {
    (2, "usage: elfscope <inspect|checksec> <FILE> [--json|--sarif] [--pretty] [--quiet] [--checks IDS] [--fail-on LEVEL]\n       elfscope list-checks [--json] [--pretty]".to_owned())
}

fn handle_help_or_version() -> Option<ExitCode> {
    let mut args = env::args_os().skip(1);
    let first = args.next()?.into_string().ok()?;
    match first.as_str() {
        "--help" | "-h" => {
            print_help();
            Some(ExitCode::SUCCESS)
        }
        "--version" | "-V" => {
            println!("elfscope {}", env!("CARGO_PKG_VERSION"));
            Some(ExitCode::SUCCESS)
        }
        "inspect" | "checksec" | "list-checks"
            if args
                .next()
                .and_then(|arg| arg.into_string().ok())
                .is_some_and(|arg| arg == "--help" || arg == "-h") =>
        {
            print_help();
            Some(ExitCode::SUCCESS)
        }
        _ => None,
    }
}

fn print_help() {
    println!("elfscope {}\nStatic inspection of ELF and optional PE binaries\n\nUsage: elfscope <inspect|checksec> <FILE> [--json|--sarif] [--pretty] [--quiet] [--no-color] [--checks IDS] [--fail-on LEVEL]\n       elfscope list-checks [--json] [--pretty]", env!("CARGO_PKG_VERSION"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn accepts_non_utf8_path_as_os_string() {
        use std::os::unix::ffi::OsStringExt;
        let path = std::ffi::OsString::from_vec(b"target-\xff".to_vec());
        let parsed = parse_args(vec!["inspect".into(), path.clone()]).expect("path retained");
        assert!(
            matches!(parsed, Command::Inspect { file, .. } if file.as_os_str() == path.as_os_str())
        );
    }

    #[test]
    fn parses_output_and_policy_options() {
        let parsed = parse_args(vec![
            "checksec".into(),
            "file".into(),
            "--json".into(),
            "--pretty".into(),
            "--fail-on".into(),
            "high".into(),
            "--checks".into(),
            "elf.nx,elf.relro".into(),
        ])
        .expect("valid args");
        assert!(
            matches!(parsed, Command::Checksec { output: OutputFormat::Json, pretty: true, fail_on: FailOn::High, checks, .. } if checks.len() == 2)
        );
    }

    #[test]
    fn rejects_invalid_flags_and_conflicting_outputs() {
        assert!(parse_args(vec!["inspect".into(), "a".into(), "--wat".into()]).is_err());
        assert!(parse_args(vec![
            "inspect".into(),
            "a".into(),
            "--json".into(),
            "--sarif".into()
        ])
        .is_err());
    }
}
