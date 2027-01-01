use super::Report;

// Names in PDF dictionaries can use #xx escapes. Inspect raw names before
// calling a library that may try an empty password. This intentionally errs
// on the side of stopping when a name also occurs in a string or comment.
pub(super) fn pdf_encryption_marker(data: &[u8]) -> bool {
    for (offset, _) in data.iter().enumerate().filter(|(_, byte)| **byte == b'/') {
        let mut name = &data[offset + 1..];
        let mut matches = true;
        for &expected in b"Encrypt" {
            let Some((&byte, rest)) = name.split_first() else {matches = false; break};
            name = rest;
            let actual = if byte == b'#' {
                let Some(hex) = name.get(..2) else {matches = false; break};
                name = &name[2..];
                let Some(value) = std::str::from_utf8(hex).ok().and_then(|s| u8::from_str_radix(s, 16).ok()) else {
                    matches = false;
                    break;
                };
                value
            } else {byte};
            if actual != expected {matches = false; break;}
        }
        if matches && name.first().is_none_or(|b| b.is_ascii_whitespace() || b"\0()<>[]{}/%".contains(b)) {
            return true;
        }
    }
    false
}

// Static indicators in fields, formulas, relationships and extracted macro
// strings. No formula calculation, script evaluation or network requests.
pub(super) fn active(report: &mut Report, source: &str, text: &str) {
    let compact = text.chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{2069}'|'\u{feff}'))
        .map(|c| c.to_ascii_lowercase()).collect::<String>();
    for (rule, markers) in [
        ("dynamic_data_exchange", &["ddeauto", "dde(", "cmd|", "cmd.exe|", "powershell|", "powershell.exe|", "msexcel|"][..]),
        ("external_data_request", &["webservice(", "importxml(", "importdata(", "importhtml(", "rtd(", "includetext", "includepicture", "msxml2.xmlhttp", "winhttp.winhttprequest", "urldownloadtofile"]),
        ("process_launch_indicator", &["exec(", "call(", "register(", "register.id(", "wscript.shell", "shell.application", "createprocess", "shellexecute", "winexec", "shell(", "shell\"", "powershell.exe", "cmd.exe", "javascript:", "vbscript:", "ms-msdt:", "file://", "ppaction://program"]),
        ("auto_execution_indicator", &["auto_open", "autoopen", "document_open", "workbook_open", "workbook_activate", "presentation_open", "autoexec", "document_close", "workbook_beforeclose"]),
        ("file_write_indicator", &["adodb.stream", "savetofile", "createtextfile", "filesystemobject", "writetext", "writefile"]),
    ] {
        if markers.iter().any(|marker| compact.contains(marker)) {
            report.flag(source, rule);
        }
    }
    if compact.contains("hyperlink(") && ["https:", "http:", "file:", "\\\\", "javascript:"].iter().any(|s| compact.contains(s)) {
        report.flag(source, "external_formula_link");
    }
}
