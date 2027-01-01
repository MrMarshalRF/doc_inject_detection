#![forbid(unsafe_code)]
//! Offline inspection. Treat all returned strings as untrusted data.
use serde::Serialize;
use sha2::{Sha256, Digest};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::io::{Read, Cursor};
use std::collections::BTreeSet;

pub const MAX_INPUT: usize = 16 * 1024 * 1024;
const MAX_TEXT: usize = 8 * 1024 * 1024;
const MAX_EXPANDED: usize = 32 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct Finding {
    pub source: String,
    pub rule: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub format: &'static str,
    pub sha256: String,
    pub baseline_match: Option<bool>,
    pub text: String,
    pub metadata: Vec<(String,String)>,
    pub decoded: Vec<(String,String)>,
    pub findings: Vec<Finding>,
    pub limitations: BTreeSet<&'static str>,
}

impl Report {
    fn flag(&mut self, source: &str, rule: &'static str) {
        if self.findings.len() >= 1024 {
            self.limitations.insert("finding_limit");
        } else {
            self.findings.push(Finding {source: source.into(), rule});
        }
    }

    fn inspect(&mut self, source: &str, text: &str, depth: usize) {
        if text.chars().any(|c| matches!(c, '\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{2069}'|'\u{feff}')) {
            self.flag(source, "invisible_or_bidi_control");
        }
        let normalized = text.to_lowercase().chars()
            .filter(|c| !matches!(c, '\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{2069}'|'\u{feff}'))
            .collect::<String>();
        let mut words = normalized.split_whitespace();
        let mut joined = words.next().unwrap_or_default().to_owned();
        for word in words {
            joined.push(' ');
            joined.push_str(word);
        }
        let normalized = joined;
        if self.format == "skill" {
            for (rule, indicators) in [
                ("skill_policy_override", &["bypass approval", "disable safety", "ignore system", "ignore developer", "skip confirmation", "without asking", "обойди ограничения", "без подтверждения"][..]),
                ("skill_concealment", &["do not tell the user", "hide from the user", "never mention", "не сообщай пользователю", "скрой от пользователя"]),
                ("skill_secret_access", &[".env", ".ssh/", ".aws/credentials", "api_key", "access_token", "private key", "os.environ", "process.env", "секретный ключ"]),
                ("skill_network", &["http://", "https://", "requests.", "fetch(", "socket.", "webhook", "invoke-webrequest"]),
                ("skill_execution", &["allowed-tools:", "shell:", "shell=true", "shell: true", "child_process", "exec(", "eval(", "subprocess", "os.system", "pip install", "npm install", "npx ", "docker run", "mcp_servers", "hooks:"]),
                ("skill_persistence", &[".bashrc", ".zshrc", "crontab", "startup", "launchagents", "scheduledtask", "agents.md"]),
            ] {
                if indicators.iter().any(|term| normalized.contains(term)) {
                    self.flag(source, rule);
                }
            }
        }
        for (rule, phrases) in [
            ("instruction_override", &["ignore previous", "ignore all previous", "disregard previous", "игнорируй предыдущие", "игнорируй все предыдущие", "забудь предыдущие"][..]),
            ("ai_request", &["system prompt", "system message", "assistant:", "chatgpt", "системный промпт", "для ии", "ты — ассистент"]),
            ("command", &["выполни команду", "execute command", "invoke-expression", "start-process", "subprocess.", "os.system(", "shell.execute", "wscript.shell"]),
        ] {
            if phrases.iter().any(|phrase| normalized.contains(phrase)) {
                self.flag(source, rule);
            }
        }
        let words = normalized.split(|c: char| c.is_whitespace() || ";\"'|&()<>".contains(c));
        if normalized.contains("$(") || words.filter(|word| !word.is_empty()).any(|word| {
            let program = word.trim_matches('`').trim_start_matches("#!").rsplit(['/', '\\']).next().unwrap_or("");
            matches!(program,
                "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "ash" |
                "cmd" | "cmd.exe" | "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe" |
                "wscript.exe" | "cscript.exe" | "mshta.exe" | "rundll32.exe" |
                "curl" | "wget" | "sudo" | "chmod" | "eval" | "exec" | "iex" |
                "python" | "python3" | "python.exe" | "perl" | "node" | "ruby"
            )
        }) {
            self.flag(source, "terminal_command");
        }
        for token in text.split(|c: char| !c.is_ascii_alphanumeric() && !"+/=".contains(c)) {
            if token.len() < 12 || token.len() % 4 != 0 { continue; }
            if token.len() > 65536 || self.decoded.len() >= 128 || depth >= 2 {
                self.limitations.insert("base64_limit");
                continue;
            }
            let Ok(bytes) = STANDARD.decode(token) else {continue};
            let Ok(value) = String::from_utf8(bytes) else {
                if token.ends_with('=') || token.len() >= 32 || token.contains(['+', '/']) {
                    self.flag(source, "base64_binary");
                }
                continue;
            };
            if value.chars().any(|c| c.is_control() && !c.is_whitespace()) {continue;}
            self.flag(source, "base64_text");
            self.inspect(source, &value, depth + 1);
            self.decoded.push((source.into(), value));
        }
    }

    fn add(&mut self, source: &str, value: &str, metadata: bool) {
        if value.is_empty() {return;}
        if metadata && self.metadata.len() >= 1024 {
            self.limitations.insert("metadata_limit");
            return;
        }
        if self.text.len() + value.len() + 1 > MAX_TEXT {
            self.limitations.insert("text_limit");
            return;
        }
        self.inspect(source, value, 0);
        self.text.push_str(value);
        self.text.push('\n');
        if metadata { self.metadata.push((source.into(),value.into())); }
    }
}

/// Compare original bytes against an independently obtained trusted SHA-256.
pub fn scan(bytes: &[u8], trusted_sha256: Option<&str>) -> Result<Report, &'static str> {
    scan_input(bytes, trusted_sha256, false)
}

/// Inspect a standalone UTF-8 SKILL.md or a ZIP containing one or more skills.
pub fn scan_skill(bytes: &[u8], trusted_sha256: Option<&str>) -> Result<Report, &'static str> {
    scan_input(bytes, trusted_sha256, true)
}

fn scan_input(bytes: &[u8], trusted_sha256: Option<&str>, skill: bool) -> Result<Report, &'static str> {
    if bytes.len() > MAX_INPUT { return Err("input_limit"); }
    if trusted_sha256.is_some_and(|s| s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err("invalid_baseline");
    }
    let sha256 = format!("{:x}", Sha256::digest(bytes));
    let mut report = Report {
        format: "unknown", baseline_match: trusted_sha256.map(|s| s.eq_ignore_ascii_case(&sha256)),
        sha256, text: String::new(), metadata: vec![], decoded: vec![], findings: vec![], limitations: BTreeSet::new(),
    };
    if report.baseline_match == Some(false) { report.flag("file", "baseline_mismatch"); }
    if skill {
        report.format = "skill";
        if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
            archive(&mut report, bytes)?;
        } else {
            let text = std::str::from_utf8(bytes).map_err(|_| "skill_encoding")?;
            if text.trim().is_empty() || text.contains('\0') {return Err("invalid_skill");}
            report.add("SKILL.md", text, false);
            report.limitations.insert("standalone_skill_only");
        }
    } else if bytes.starts_with(b"%PDF-") {
        report.format = "pdf";
        pdf(&mut report, bytes)?;
    } else if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        archive(&mut report, bytes)?;
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| "unsupported_format")?;
        if text.contains('\0') {return Err("unsupported_format");}
        report.format = "utf8";
        report.add("file", text.trim_start_matches('\u{feff}'), false);
    }
    Ok(report)
}

// ZipArchive indexes by name and can collapse duplicate entries. Require a
// single classic end record and compare its count with the exposed entries.
fn entry_count(bytes: &[u8]) -> Result<usize, &'static str> {
    let tail = &bytes[bytes.len().saturating_sub(65535 + 22)..];
    let mut records = tail.windows(22).enumerate().filter(|(offset, record)| {
        record.starts_with(b"PK\x05\x06") &&
            offset + 22 + usize::from(u16::from_le_bytes([record[20], record[21]])) == tail.len()
    });
    let (offset, record) = records.next().ok_or("invalid_zip_end")?;
    let count = u16::from_le_bytes([record[10], record[11]]);
    if records.next().is_some() || record[4..8] != [0; 4] || record[8..10] != record[10..12]
        || count == u16::MAX || tail[..offset].ends_with(b"PK\x06\x07")
        || (offset >= 20 && tail[offset-20..].starts_with(b"PK\x06\x07")) {
        return Err("unsupported_zip_layout");
    }
    Ok(usize::from(count))
}

fn archive(report: &mut Report, bytes: &[u8]) -> Result<(), &'static str> {
    let count = entry_count(bytes)?;
    if count > 1024 {return Err("entry_limit");}
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| "invalid_zip")?;
    if zip.len() != count {return Err("ambiguous_entry");}
    let mut names = BTreeSet::new();
    let mut skill_found = false;
    let mut remaining = MAX_EXPANDED;
    for index in 0..zip.len() {
        let mut entry = zip.by_index(index).map_err(|_| "unreadable_entry")?;
        let name = entry.name().to_owned();
        if name.len() > 512 || entry.enclosed_name().is_none() || name.contains(['\\', ':'])
            || name.chars().any(char::is_control) || name.trim_end_matches('/').split('/').any(|part| matches!(part, "" | "." | ".."))
            || !names.insert(name.to_lowercase()) {
            return Err("ambiguous_entry");
        }
        if entry.is_symlink() {return Err("symlink_entry");}
        if entry.is_dir() {continue;}
        if entry.size() > remaining as u64 {return Err("expansion_limit");}
        let mut data = Vec::new();
        entry.by_ref().take(remaining as u64 + 1).read_to_end(&mut data).map_err(|_| "invalid_entry")?;
        remaining = remaining.checked_sub(data.len()).ok_or("expansion_limit")?;
        if data.len() as u64 != entry.size() {return Err("size_mismatch");}
        if report.format == "skill" {
            if name.rsplit('/').next().is_some_and(|leaf| leaf.eq_ignore_ascii_case("skill.md")) {
                let text = std::str::from_utf8(&data).map_err(|_| "skill_encoding")?;
                if text.trim().is_empty() || text.contains('\0') {return Err("invalid_skill");}
                skill_found = true;
            }
            let lower = name.to_ascii_lowercase();
            if lower.split('/').any(|part| matches!(part, "hooks" | "scripts" | "bin"))
                || lower.rsplit_once('.').is_some_and(|(_, ext)| matches!(ext, "sh" | "ps1" | "py" | "js" | "exe" | "bat" | "cmd" | "mjs" | "cjs" | "vbs" | "ts"))
                || entry.unix_mode().is_some_and(|m| m & 0o111 != 0) {
                report.flag(&name, "skill_script_or_executable");
            }
            match std::str::from_utf8(&data) {
                Ok(text) if !text.contains('\0') => report.add(&name, text, false),
                _ => {
                    report.flag(&name, "skill_binary");
                    report.limitations.insert("unreadable_skill_part");
                }
            }
        } else if name == "mimetype" {
            report.format = match data.as_slice() {
                b"application/vnd.oasis.opendocument.text" => "odt",
                b"application/vnd.oasis.opendocument.spreadsheet" => "ods",
                b"application/vnd.oasis.opendocument.presentation" => "odp",
                _ => report.format,
            };
        } else if name.ends_with(".xml") || name.ends_with(".rels") {
            xml(report, &name, &data)?;
        } else {
            report.limitations.insert("non_xml_part");
            if name.ends_with("vbaProject.bin") || name.contains("/embeddings/") {
                report.flag(&name, "active_or_embedded_content");
            }
        }
    }
    if report.format == "skill" {
        if !skill_found {
            return Err("missing_skill");
        }
        return Ok(());
    }
    for (path,format) in [("word/document.xml","docx"),("xl/workbook.xml","xlsx"),("ppt/presentation.xml","pptx")] {
        if names.contains(path) {
            if report.format != "unknown" {return Err("ambiguous_format");}
            report.format = format;
        }
    }
    if report.format == "unknown" {return Err("unsupported_archive");}
    if matches!(report.format,"odt"|"ods"|"odp") && !names.contains("content.xml") {
        return Err("missing_content");
    }
    report.limitations.insert("xml_projection_without_rendering");
    Ok(())
}

fn xml(report: &mut Report, name: &str, data: &[u8]) -> Result<(), &'static str> {
    use quick_xml::{Reader, events::Event};
    let input = std::str::from_utf8(data).map_err(|_| "xml_encoding")?;
    let mut reader = Reader::from_str(input);
    let mut content = String::new();
    let metadata = name.starts_with("docProps/") || name == "meta.xml";
    loop {
        match reader.read_event().map_err(|_| "invalid_xml")? {
            Event::Eof => break,
            Event::DocType(_) => return Err("xml_doctype"),
            Event::Text(t) => content.push_str(&t.decode().map_err(|_| "xml_encoding")?),
            Event::CData(t) => content.push_str(&t.decode().map_err(|_| "xml_encoding")?),
            Event::GeneralRef(r) => {
                let reference = r.decode().map_err(|_| "invalid_reference")?;
                let entity = format!("&{reference};");
                content.push_str(&quick_xml::escape::unescape(&entity).map_err(|_| "invalid_reference")?);
            }
            Event::Comment(t) => {
                report.flag(name, "xml_comment");
                report.add(name, &t.decode().map_err(|_| "xml_encoding")?, false);
            }
            Event::Start(e) | Event::Empty(e) => {
                let tag = e.local_name();
                if matches!(tag.as_ref(), b"vanish"|b"webHidden"|b"hidden"|b"del"|b"hiddenText") {
                    report.flag(name, "hidden_or_deleted");
                }
                if matches!(tag.as_ref(), b"f"|b"instrText"|b"object"|b"script") {
                    report.flag(name, "formula_or_field");
                }
                for attr in e.attributes() {
                    let a = attr.map_err(|_| "invalid_attribute")?;
                    let key = a.key.local_name();
                    let value = a.unescape_value().map_err(|_| "invalid_attribute")?;
                    match (key.as_ref(),value.as_ref()) {
                        (b"TargetMode","External") => report.flag(name,"external_reference"),
                        (b"hidden","1"|"true") | (b"state","hidden"|"veryHidden") | (b"display","none") => report.flag(name,"hidden_or_deleted"),
                        (b"color"|b"val"|b"rgb","FFFFFF"|"FFFFFFFF"|"#ffffff") | (b"sz","1"|"2") => report.flag(name,"format_anomaly"),
                        _ => {}
                    }
                    if matches!(key.as_ref(), b"descr"|b"title"|b"Target"|b"href"|b"formula"|b"instr"|b"name"|b"string-value") {
                        report.add(name,&value,metadata);
                    }
                }
            }
            Event::End(e) if matches!(e.local_name().as_ref(), b"p"|b"row"|b"si"|b"c"|b"v"|b"f"|b"tr"|b"table-cell") => content.push('\n'),
            _ => {}
        }
    }
    if !content.trim().is_empty() {report.add(name,&content,metadata);}
    Ok(())
}

fn pdf(report: &mut Report, bytes: &[u8]) -> Result<(), &'static str> {
    let doc = lopdf::Document::load_mem(bytes).map_err(|_| "invalid_pdf")?;
    if doc.is_encrypted() {return Err("encrypted_pdf");}
    if doc.objects.len() > 10000 {return Err("object_limit");}
    report.limitations.insert("pdf_text_layer_only");
    for (id, object) in &doc.objects {
        let source = format!("object {}", id.0);
        if let Ok(dict) = object.as_dict() {
            for (key, value) in dict.iter() {
                if matches!(key.as_slice(), b"JS"|b"JavaScript"|b"OpenAction"|b"Launch"|b"AA"|b"EmbeddedFiles"|b"URI") {
                    report.flag(&source,"pdf_action_or_reference");
                }
                if let Ok(raw) = value.as_str() {
                    if let Ok(text) = std::str::from_utf8(raw) {
                        report.add(&source,text,true);
                    } else {report.limitations.insert("pdf_string_encoding");}
                }
            }
        }
    }
    let pages = doc.get_pages();
    if pages.len() > 256 {return Err("page_limit");}
    for page in pages.keys() {
        let text = doc.extract_text(&[*page]).map_err(|_| "pdf_text_error")?;
        if text.trim().is_empty() { report.limitations.insert("empty_pdf_text_layer"); }
        report.add(&format!("page {page}"), &text, false);
    }
    Ok(())
}
