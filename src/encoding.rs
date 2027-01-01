use super::{binary, Report};
use base64::{engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD}, Engine};

fn alphabet(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || "+/=_-".contains(ch)
}

fn decode(report: &mut Report, source: &str, token: &str, depth: usize, explicit: bool) {
    if token.len() < (if explicit { 8 } else { 12 }) || token.len() % 4 == 1 {return;}
    if token.len() > 65536 || report.decoded.len() >= 128 || depth >= 4 {
        if explicit || token.len() >= 32 {report.limitations.insert("base64_limit");}
        return;
    }
    let engine = match (token.contains(['-', '_']), token.ends_with('=')) {
        (true, true) => &URL_SAFE,
        (true, false) => &URL_SAFE_NO_PAD,
        (false, true) => &STANDARD,
        (false, false) => &STANDARD_NO_PAD,
    };
    let Ok(bytes) = engine.decode(token) else {return};
    let kind = binary::kind(&bytes);
    if binary::is_executable(kind) || matches!(kind, "ole" | "pdf" | "zip" | "gzip") {
        report.flag(source, "base64_binary");
        if binary::is_executable(kind) {report.flag(source, "executable_signature");}
        report.limitations.insert("base64_binary_partial");
        for run in bytes.split(|b| !b.is_ascii_graphic() && *b != b' ').filter(|v| v.len() >= 6).take(32) {
            if let Ok(value) = std::str::from_utf8(run) {report.inspect(source, value, depth + 1);}
        }
        return;
    }
    let wide = explicit && bytes.len() % 2 == 0 &&
        (bytes.starts_with(&[0xff, 0xfe]) || bytes.chunks_exact(2).filter(|c| c[1] == 0).count() * 4 >= bytes.len());
    let decoded = if wide {
        let (value, _, invalid) = encoding_rs::UTF_16LE.decode(&bytes);
        (!invalid).then(|| value.into_owned())
    } else {
        String::from_utf8(bytes).ok()
    };
    let Some(value) = decoded else {
        if explicit {report.flag(source, "base64_binary");}
        return;
    };
    if value.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        if explicit {report.flag(source, "base64_binary");}
        return;
    }
    // Ordinary words can accidentally decode to a mix of unrelated glyphs.
    // Apply this heuristic only to unmarked alphabetic tokens without padding.
    if !explicit && token.bytes().all(|b| b.is_ascii_alphabetic()) && !value.is_ascii() &&
        !value.chars().any(|c| matches!(c, '\u{0400}'..='\u{04ff}')) &&
        value.chars().filter(|c| c.is_alphanumeric() || c.is_whitespace()).count() * 4 < value.chars().count() * 3 {
        return;
    }
    report.flag(source, "base64_text");
    if depth > 0 {report.flag(source, "obfuscation_multiple_encoding_layers");}
    report.decoded.push((format!("{}{source}", report.prefix), value.clone()));
    report.inspect(source, &value, depth + 1);
}

pub(super) fn inspect(report: &mut Report, source: &str, text: &str, depth: usize) {
    let mut wrapped = String::new();
    let mut lines = 0;
    for line in text.lines().chain(std::iter::once("")) {
        let line = line.trim();
        if (line.len() >= 12 || lines > 0 && !line.is_empty()) && line.bytes().all(|b| alphabet(char::from(b))) {
            if wrapped.len() + line.len() <= 65536 {
                wrapped.push_str(line);
                lines += 1;
            } else {report.limitations.insert("base64_limit");}
            if !line.ends_with('=') {continue;}
        }
        if lines > 1 {decode(report, source, &wrapped, depth, false);}
        lines = 0;
        wrapped.clear();
    }
    for token in text.split(|c: char| !alphabet(c)) {
        if token.len() < 8 {continue;}
        let offset = token.as_ptr() as usize - text.as_ptr() as usize;
        let prefix = &text[..offset];
        let tail = &prefix.as_bytes()[prefix.len().saturating_sub(64)..];
        let argument = tail.rsplit(|b| b.is_ascii_whitespace()).find(|part| !part.is_empty() && *part != b"\"" && *part != b"'").unwrap_or_default();
        let powershell = argument.eq_ignore_ascii_case(b"-encodedcommand") || argument.eq_ignore_ascii_case(b"-enc");
        if token.len() < 12 && !powershell { continue; }
        let explicit = powershell || prefix.ends_with("base64,") || prefix.ends_with("base64:") || prefix.ends_with("Base64:");
        if !explicit && (prefix.ends_with("://") || prefix.ends_with("..") || (token.starts_with('/') && token[1..].contains('/'))) {continue;}
        decode(report, source, token, depth, explicit);
    }
}
