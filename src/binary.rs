use super::{archive, legacy, pdf, Report};

pub(super) fn kind(data: &[u8]) -> &'static str {
    if data.starts_with(legacy::MAGIC) { "ole" }
    else if data.starts_with(b"%PDF-") { "pdf" }
    else if data.starts_with(b"PK\x03\x04") { "zip" }
    else if data.starts_with(b"MZ") { "pe_candidate" }
    else if data.starts_with(b"\x7fELF") { "elf" }
    else if matches!(data.get(..4), Some(b"\xfe\xed\xfa\xce" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xcf\xfa\xed\xfe")) { "mach_o" }
    else if data.starts_with(b"\xca\xfe\xba\xbe") { "java_or_universal_binary" }
    else if data.starts_with(b"\0asm") { "wasm" }
    else if data.starts_with(b"dex\n") { "dex" }
    else if data.starts_with(b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46") { "windows_shortcut" }
    else if data.starts_with(b"\x89PNG\r\n\x1a\n") { "png" }
    else if data.starts_with(b"\xff\xd8\xff") { "jpeg" }
    else if data.starts_with(b"\x1f\x8b") { "gzip" }
    else if data.starts_with(b"#!") { "script" }
    else if std::str::from_utf8(data).is_ok() && !data.contains(&0) { "utf8" }
    else { "binary" }
}

pub(super) fn is_executable(kind: &str) -> bool {
    matches!(kind, "pe_candidate" | "elf" | "mach_o" | "java_or_universal_binary" | "wasm" | "dex" | "windows_shortcut" | "script")
}

pub(super) fn inspect(report: &mut Report, source: &str, data: &[u8]) -> Result<(), &'static str> {
    let kind = kind(data);
    if matches!(kind, "png" | "jpeg") {
        match super::media::read(report, source, data) {
            Err("expansion_limit") => return Err("expansion_limit"),
            Err(_) => { report.limitations.insert("unreadable_image_metadata"); }
            Ok(()) => {}
        }
        return Ok(());
    }
    if is_executable(kind) {
        report.flag(source, "executable_signature");
    }
    if matches!(kind, "pdf" | "ole" | "zip") {
        report.flag(source, "nested_document");
        if report.nesting >= 2 {
            report.limitations.insert("nesting_limit");
            return Ok(());
        }
        let previous = report.format;
        let prefix = std::mem::take(&mut report.prefix);
        report.prefix = format!("{prefix}{source}!/");
        report.nesting += 1;
        report.format = "unknown";
        let outcome = match kind {
            "pdf" => pdf::read(report, data),
            "ole" => legacy::read(report, data),
            _ => archive(report, data),
        };
        report.format = previous;
        report.prefix = prefix;
        report.nesting -= 1;
        if matches!(outcome, Err("expansion_limit" | "part_limit" | "object_limit" | "entry_limit")) {
            return outcome;
        }
        if outcome.is_err() {
            report.limitations.insert("unreadable_nested_document");
            report.flag(source, "nested_parse_error");
        }
        return Ok(());
    }
    if matches!(kind, "utf8" | "script") {
        if let Ok(text) = std::str::from_utf8(data) {
            super::indicators::active(report, source, text);
            report.add(source, text, false);
            return Ok(());
        }
    }
    report.limitations.insert("binary_strings_only");
    strings(report, source, data);
    Ok(())
}

// Raw evidence only. Never interpret an embedded executable or script.
pub(super) fn strings(report: &mut Report, source: &str, data: &[u8]) {
    for run in data.split(|b| !b.is_ascii_graphic() && *b != b' ') {
        if run.len() >= 6 {
            if let Ok(text) = std::str::from_utf8(run) {
                super::indicators::active(report, source, text);
                report.add(source, text, false);
            }
        }
    }
    for alignment in 0..=1 {
        let mut run = String::new();
        for pair in data.get(alignment..).unwrap_or_default().chunks_exact(2) {
            let unit = u16::from_le_bytes([pair[0], pair[1]]);
            if matches!(unit, 0x20..=0x7e | 0x400..=0x4ff) {
                run.push(char::from_u32(unit.into()).unwrap_or_default());
            } else {
                if run.len() >= 6 {
                    super::indicators::active(report, source, &run);
                    report.add(source, &run, false);
                }
                run.clear();
            }
        }
        if run.len() >= 6 {
            super::indicators::active(report, source, &run);
            report.add(source, &run, false);
        }
    }
}
