use doc_inject_detection::{compare, scan, scan_skill, MAX_INPUT};
use std::io::{Read, Write};

#[cfg(target_os = "linux")]
mod sandbox;

fn run() -> Result<(), &'static str> {
    let mut args = std::env::args().skip(1);
    let first = args.next().ok_or("expected --json or --txt")?;
    let skill = first == "--skill";
    let comparison = first == "--compare";
    let mode = if skill || comparison { args.next().ok_or("expected --json or --txt")? } else { first };
    if mode != "--json" && mode != "--txt" {return Err("invalid_mode");}
    let baseline = args.next();
    if args.next().is_some() {return Err("unexpected_argument");}
    if comparison && (baseline.is_some() || mode != "--json") {return Err("expected --compare --json");}
    let mut input = std::io::stdin().lock();
    let mut previous = Vec::new();
    if comparison {
        let mut length = [0u8; 8];
        input.read_exact(&mut length).map_err(|_| "read_error")?;
        let size = u64::from_le_bytes(length);
        if size == 0 || size > MAX_INPUT as u64 {return Err("baseline_limit");}
        previous.resize(size as usize, 0);
        input.read_exact(&mut previous).map_err(|_| "read_error")?;
    }
    let mut data = Vec::new();
    input.take(MAX_INPUT as u64 + 1).read_to_end(&mut data).map_err(|_| "read_error")?;
    let inspect = if skill { scan_skill } else { scan };
    let report = if comparison {compare(&previous, &data)?} else {inspect(&data, baseline.as_deref())?};
    let mut output = std::io::stdout().lock();
    if mode == "--txt" {
        output.write_all(report.text.as_bytes()).map_err(|_| "write_error")?;
    } else {
        serde_json::to_writer(&mut output, &report).map_err(|_| "write_error")?;
    }
    output.flush().map_err(|_| "write_error")?;
    if report.encrypted {
        eprintln!("encrypted_content_not_inspected");
    }
    if !report.findings.is_empty() || !report.limitations.is_empty() {
        return Err("review_required");
    }
    Ok(())
}

fn main() {
    #[cfg(target_os = "linux")]
    if sandbox::lock().is_err() {
        eprintln!("sandbox_failed");
        std::process::exit(3);
    }
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(if error == "review_required" {2} else {1});
    }
}
