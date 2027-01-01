use super::Report;

// Static RTF text projection. Never interpret fields, objects or control words as actions.
pub(super) fn read(report: &mut Report, data: &[u8]) -> Result<(), &'static str> {
    report.limitations.insert("rtf_partial_projection");
    let mut output = String::new();
    let mut rest = data;
    let mut groups = Vec::new();
    let mut fallback = 1usize;
    while let Some(&byte) = rest.first() {
        rest = &rest[1..];
        match byte {
            b'{' => {
                groups.push(fallback);
                if groups.len() > 256 {return Err("rtf_depth");}
            }
            b'}' => fallback = groups.pop().ok_or("invalid_rtf")?,
            b'\\' => {
                let next = *rest.first().ok_or("invalid_rtf")?;
                if next == b'\'' {
                    let hex = std::str::from_utf8(rest.get(1..3).ok_or("invalid_rtf")?).map_err(|_| "invalid_rtf")?;
                    let byte = u8::from_str_radix(hex, 16).map_err(|_| "invalid_rtf")?;
                    output.push_str(&encoding_rs::WINDOWS_1252.decode(&[byte]).0);
                    if output.len() > super::MAX_TEXT {return Err("text_limit");}
                    rest = &rest[3..];
                    continue;
                }
                if !next.is_ascii_alphabetic() {
                    if matches!(next, b'\\' | b'{' | b'}') {output.push(char::from(next));}
                    rest = &rest[1..];
                    continue;
                }
                let size = rest.iter().take_while(|b| b.is_ascii_alphabetic()).count();
                let word = &rest[..size];
                rest = &rest[size..];
                let digits = rest.iter().take_while(|b| b.is_ascii_digit() || **b == b'-').count();
                let arg = std::str::from_utf8(&rest[..digits]).ok().and_then(|s| s.parse::<i32>().ok());
                rest = &rest[digits..];
                if rest.first() == Some(&b' ') {rest = &rest[1..];}
                match word {
                    b"par" | b"line" | b"row" => output.push('\n'),
                    b"tab" | b"cell" => output.push('\t'),
                    b"v" if arg != Some(0) => report.flag("file", "hidden_or_deleted"),
                    b"fs" if arg.is_some_and(|v| v <= 4) => report.flag("file", "tiny_text"),
                    b"object" | b"objdata" => report.flag("file", "active_or_embedded_content"),
                    b"uc" => fallback = arg.unwrap_or(1).clamp(0, 16) as usize,
                    b"u" => {
                        let unit = arg.ok_or("invalid_rtf")? as u16;
                        output.push(char::from_u32(unit.into()).unwrap_or('\u{fffd}'));
                        for _ in 0..fallback {
                            if rest.starts_with(b"\\'") && rest.len() >= 4 {rest = &rest[4..];}
                            else if rest.first().is_some_and(|v| !matches!(v, b'{' | b'}' | b'\\')) {rest = &rest[1..];}
                            else {break;}
                        }
                    }
                    b"bin" => {
                        let size = usize::try_from(arg.ok_or("invalid_rtf")?).map_err(|_| "invalid_rtf")?;
                        let payload = rest.get(..size).ok_or("invalid_rtf")?;
                        report.part("rtf#bin", payload, super::binary::kind(payload))?;
                        super::binary::inspect(report, "rtf#bin", payload)?;
                        rest = &rest[size..];
                    }
                    _ => {}
                }
            }
            b'\r' | b'\n' => {}
            b if b.is_ascii() => output.push(char::from(b)),
            b => output.push_str(&encoding_rs::WINDOWS_1252.decode(&[b]).0),
        }
        if output.len() > super::MAX_TEXT {return Err("text_limit");}
    }
    if !groups.is_empty() {return Err("invalid_rtf");}
    super::indicators::active(report, "rtf#text", &output);
    report.add("rtf#text", &output, false);
    Ok(())
}
