use super::Report;

/// Keep ordinary Cyrillic intact. Fold lookalikes only inside mixed tokens
/// and join adjacent quoted literals without evaluating expressions.
pub(super) fn normalize(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, output: &mut String| {
        if token.bytes().any(|b| b.is_ascii_alphabetic()) {
            for ch in token.chars() {
                output.push(match ch {
                    'а' => 'a', 'е' => 'e', 'о' => 'o', 'р' => 'p', 'с' => 'c', 'х' => 'x',
                    'у' => 'y', 'і' => 'i', 'ј' => 'j', 'ѕ' => 's', other => other,
                });
            }
        } else {output.push_str(token);}
        token.clear();
    };
    for ch in text.chars() {
        if ch.is_alphabetic() {token.push(ch);} else {flush(&mut token, &mut output); output.push(ch);}
    }
    flush(&mut token, &mut output);
    for delimiter in ["\"+\"", "'+'", "\"&\"", "'&'"] {
        if output.contains(delimiter) {output = output.replace(delimiter, "");}
    }
    output
}

// Conservative text indicators. No interpreter, macro expansion or execution.
pub(super) fn inspect(report: &mut Report, source: &str, text: &str, depth: usize) {
    if text.chars().any(|ch| matches!(ch, '\u{00ad}' | '\u{034f}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')) {
        report.flag(source, "obfuscation_invisible_characters");
    }
    let mut latin = false;
    let mut cyrillic = false;
    for ch in text.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphabetic() {latin = true;}
        else if matches!(ch, 'а'..='я' | 'А'..='Я' | 'Ё' | 'ё') {cyrillic = true;}
        else {
            if latin && cyrillic {
                report.flag(source, "obfuscation_mixed_script_token");
                break;
            }
            latin = false;
            cyrillic = false;
        }
    }
    let lower = text.to_ascii_lowercase();
    if ["-encodedcommand", "frombase64string", "string.fromcharcode", "chrw(", "strreverse(", "unescape(", "decodeuricomponent(", "[char]", "charcodeat(", "base64.b64decode(", "bytes.fromhex("].iter().any(|s| lower.contains(s))
        || lower.matches("chr(").take(3).count() >= 3 {
        report.flag(source, "obfuscation_encoding_construct");
    }
    if lower.matches("\"&\"").take(2).count() == 2 || lower.matches("'+'").take(2).count() == 2 ||
        lower.matches("\"+\"").take(2).count() == 2 || lower.matches('\u{60}').take(4).count() >= 4 && lower.contains("powershell") {
        report.flag(source, "obfuscation_fragmented_string");
    }
    if depth >= 4 {
        if text.contains("\\x") || text.contains('%') {report.limitations.insert("obfuscation_limit");}
        return;
    }
    let bytes = text.as_bytes();
    let mut decoded = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let step = if bytes[at] == b'%' {1} else if bytes[at..].starts_with(b"\\x") {2} else {0};
        let value = if step == 0 {None} else {
            bytes.get(at + step..at + step + 2)
                .filter(|p| p.iter().all(u8::is_ascii_hexdigit))
                .and_then(|p| std::str::from_utf8(p).ok())
                .and_then(|p| u8::from_str_radix(p, 16).ok())
        };
        if let Some(value) = value {
            decoded.push(value);
            at += step + 2;
        } else {
            if decoded.len() >= 4 {check_escaped(report, source, &decoded, depth);}
            decoded.clear();
            at += 1;
        }
        if decoded.len() >= 65536 {
            report.limitations.insert("obfuscation_limit");
            return;
        }
    }
    if decoded.len() >= 4 {check_escaped(report, source, &decoded, depth);}
}

fn check_escaped(report: &mut Report, source: &str, bytes: &[u8], depth: usize) {
    report.flag(source, "obfuscation_encoded_bytes");
    if report.decoded.len() >= 128 {
        report.limitations.insert("obfuscation_limit");
        return;
    }
    if let Ok(value) = std::str::from_utf8(bytes) {
        if value.chars().any(|c| c.is_control() && !c.is_whitespace()) {
            report.limitations.insert("obfuscation_binary_bytes");
            return;
        }
        report.decoded.push((format!("{}{source}", report.prefix), value.to_owned()));
        report.inspect(source, value, depth + 1);
    } else {report.limitations.insert("obfuscation_binary_bytes");}
}
