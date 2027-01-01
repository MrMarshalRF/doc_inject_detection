use doc_inject_detection::{compare, scan, scan_skill, MAX_INPUT};
use std::{fs::File, io::{self, IsTerminal, Read, Write}, path::PathBuf};

mod pretty;
#[cfg(target_os = "linux")]
mod sandbox;

const HELP: &str = "doc-inject scan FILE [--pretty|--json|--txt]
doc-inject skill FILE [--pretty|--json|--txt]
Use - for stdin. Legacy stdin modes: [--skill] --json|--txt [SHA256], --compare --json.
Exit codes: 0 no indicators, 2 review or danger, 1 error, 3 sandbox failure.
Native scans lack Docker isolation. Use the isolated container for untrusted input.";

#[derive(Clone, Copy, PartialEq)]
enum Mode { Pretty, Json, Text }

fn mode(value: &str) -> Result<Mode, &'static str> {
    match value {
        "--json" => Ok(Mode::Json),
        "--txt" => Ok(Mode::Text),
        "--pretty" => Ok(Mode::Pretty),
        _ => Err("invalid_mode"),
    }
}

fn open_input(path: &PathBuf) -> Result<File, &'static str> {
    if !path.symlink_metadata().map_err(|_| "input_unavailable")?.is_file() {
        return Err("expected_regular_file");
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(|_| "input_unavailable")?;
    let meta = file.metadata().map_err(|_| "input_unavailable")?;
    if !meta.is_file() { return Err("expected_regular_file"); }
    if meta.len() > MAX_INPUT as u64 { return Err("input_limit"); }
    Ok(file)
}

fn run() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next().ok_or("use --help")?;
    let first = first.to_str().ok_or("invalid_mode")?;
    if matches!(first, "--help" | "-h" | "--version") {
        if args.next().is_some() { return Err("unexpected_argument"); }
        if first == "--version" { println!("doc-inject {}", env!("CARGO_PKG_VERSION")); }
        else { println!("{HELP}"); }
        return Ok(());
    }
    let skill = matches!(first, "skill" | "--skill");
    let comparison = first == "--compare";
    let mut baseline = None;
    let mut file = None;
    let output_mode = if matches!(first, "scan" | "skill") {
        let path = args.next().ok_or("expected_file_or_stdin")?;
        let selected = match args.next() {
            None => Mode::Pretty,
            Some(arg) => mode(arg.to_str().ok_or("invalid_mode")?)?,
        };
        if args.next().is_some() { return Err("unexpected_argument"); }
        if path != "-" { file = Some(open_input(&path.into())?); }
        selected
    } else {
        let selected = if skill || comparison {
            let arg = args.next().ok_or("expected_output_mode")?;
            mode(arg.to_str().ok_or("invalid_mode")?)?
        } else { mode(first)? };
        baseline = args.next().map(|s| s.into_string().map_err(|_| "invalid_baseline")).transpose()?;
        if args.next().is_some() { return Err("unexpected_argument"); }
        if comparison && (baseline.is_some() || selected != Mode::Json) {
            return Err("expected --compare --json");
        }
        selected
    };
    let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
        && std::env::var_os("TERM").as_deref() != Some(std::ffi::OsStr::new("dumb"));
    let progress = output_mode == Mode::Pretty && io::stderr().is_terminal();
    if file.is_some() && io::stderr().is_terminal() {
        eprintln!("Native scan. Use isolated Docker for untrusted input.");
    }
    let mut input: Box<dyn Read> = match file {
        Some(file) => Box::new(file),
        None => Box::new(io::stdin().lock()),
    };
    #[cfg(target_os = "linux")]
    sandbox::lock().map_err(|_| "sandbox_failed")?;
    if progress { eprintln!("Reading input..."); }
    let mut previous = Vec::new();
    if comparison {
        let mut length = [0u8; 8];
        input.read_exact(&mut length).map_err(|_| "read_error")?;
        let size = u64::from_le_bytes(length);
        if size == 0 || size > MAX_INPUT as u64 { return Err("baseline_limit"); }
        previous.resize(size as usize, 0);
        input.read_exact(&mut previous).map_err(|_| "read_error")?;
    }
    let mut data = Vec::new();
    input.take(MAX_INPUT as u64 + 1).read_to_end(&mut data).map_err(|_| "read_error")?;
    if progress { eprintln!("Inspecting {} bytes...", data.len()); }
    let inspect = if skill { scan_skill } else { scan };
    let report = if comparison { compare(&previous, &data)? } else { inspect(&data, baseline.as_deref())? };
    let mut output = io::stdout().lock();
    match output_mode {
        Mode::Text => output.write_all(report.text.as_bytes()).map_err(|_| "write_error")?,
        Mode::Json => serde_json::to_writer(&mut output, &report).map_err(|_| "write_error")?,
        Mode::Pretty => pretty::write(&mut output, &report, color).map_err(|_| "write_error")?,
    }
    output.flush().map_err(|_| "write_error")?;
    if report.encrypted { eprintln!("encrypted_content_not_inspected"); }
    if !report.findings.is_empty() || !report.limitations.is_empty() {
        return Err("review_required");
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(match error { "review_required" => 2, "sandbox_failed" => 3, _ => 1 });
    }
}
