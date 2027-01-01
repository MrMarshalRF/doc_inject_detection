#![forbid(unsafe_code)]
//! Offline inspection. Treat all returned strings as untrusted data.
use serde::Serialize;
use sha2::{Sha256, Digest};
use std::io::{Read, Cursor};
use std::collections::BTreeSet;
mod legacy;
mod binary;
mod pdf;
mod pdf_filters;
mod pdf_map;
mod skill_map;
pub use pdf_map::{PdfObject, PageLink, ObjectRevision};
pub use skill_map::{SkillMap, SkillLink, SkillPermission};
mod layout;
mod media;
mod rich_text;
mod indicators;
mod coverage;
mod obfuscation;
mod commands;
mod encoding;
mod signature;
mod xml_signature;
mod xml_references;
pub use signature::Signer;
pub use coverage::{SignatureCoverage, Reference, Change};

pub const MAX_INPUT: usize = 16 * 1024 * 1024;
const MAX_TEXT: usize = 8 * 1024 * 1024;
const MAX_EXPANDED: usize = 32 * 1024 * 1024;

#[derive(Debug, Serialize, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub source: String,
    pub rule: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Part {
    pub source: String,
    pub size: usize,
    pub sha256: String,
    pub kind: &'static str,
}

impl Part {
    /// A script extension never overrides a binary signature.
    pub fn is_text_script(&self) -> bool {
        let text_extension = commands::script_name(&self.source);
        match self.kind {
            "utf8" => text_extension,
            "script" => text_extension || !commands::executable_name(&self.source),
            _ => false,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TextSpan {
    pub source: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub format: &'static str,
    /// True if a protection marker was found in the file or a nested part.
    pub encrypted: bool,
    /// Structural signature indicators only. No trust or authenticity verdict.
    pub signature_markers: Vec<String>,
    pub signature_coverage: Vec<SignatureCoverage>,
    pub pdf_objects: Vec<PdfObject>,
    pub pdf_links: Vec<PageLink>,
    pub skill_maps: Vec<SkillMap>,
    pub baseline_changes: Vec<Change>,
    pub baseline_new_findings: Vec<Finding>,
    pub sha256: String,
    pub baseline_match: Option<bool>,
    pub text: String,
    pub metadata: Vec<(String,String)>,
    pub decoded: Vec<(String,String)>,
    pub findings: Vec<Finding>,
    pub limitations: BTreeSet<&'static str>,
    pub parts: Vec<Part>,
    pub spans: Vec<TextSpan>,
    #[serde(skip)]
    skill_calls: Vec<(String, Option<String>)>,
    #[serde(skip)]
    remaining: usize,
    #[serde(skip)]
    nesting: u8,
    #[serde(skip)]
    prefix: String,
    #[serde(skip)]
    compare_revisions: bool,
}

impl Report {
    fn empty(sha256: String, baseline_match: Option<bool>) -> Self {
        Self {
            format: "unknown", encrypted: false, signature_markers: vec![], signature_coverage: vec![],
            pdf_objects: vec![], pdf_links: vec![], skill_maps: vec![],
            baseline_changes: vec![], baseline_new_findings: vec![],
            sha256, baseline_match, text: String::new(), metadata: vec![], decoded: vec![], findings: vec![],
            limitations: BTreeSet::new(), parts: vec![], spans: vec![], remaining: MAX_EXPANDED, nesting: 0,
            prefix: String::new(), compare_revisions: true, skill_calls: Vec::new(),
        }
    }
    /// Every detected command in this source must be a direct call to a resolved text script.
    pub fn only_local_script_calls(&self, source: &str) -> bool {
        if self.format != "skill" || self.limitations.contains("finding_limit") {
            return false;
        }
        let mut calls = self.skill_calls.iter().filter(|(name, _)| name == source).peekable();
        calls.peek().is_some() && calls.all(|(_, path)| {
            let Some(path) = path else { return false };
            self.skill_maps.iter().flat_map(|map| &map.links).any(|link| {
                link.source == source && link.status == "resolved" && link.raw == *path
                    && link.target.as_ref().is_some_and(|target| {
                        self.parts.iter().any(|p| p.source == *target && p.is_text_script())
                            && !self.findings.iter().any(|f| f.source == *target && f.rule == "skill_binary")
                    })
            })
        })
    }

    fn protected(&mut self, source: &str) {
        self.encrypted = true;
        self.flag(source, "encrypted_content");
        self.limitations.insert("encrypted_content_not_inspected");
    }

    fn signature(&mut self, source: &str) {
        if self.signature_markers.len() >= 128 {
            self.limitations.insert("signature_marker_limit");
            return;
        }
        self.signature_markers.push(format!("{}{source}", self.prefix));
    }

    fn flag(&mut self, source: &str, rule: &'static str) {
        if self.findings.len() >= 1024 {
            self.limitations.insert("finding_limit");
        } else {
            self.findings.push(Finding {source: format!("{}{source}", self.prefix), rule});
        }
    }

    fn inspect(&mut self, source: &str, text: &str, depth: usize) {
        obfuscation::inspect(self, source, text, depth);
        if text.chars().any(|c| matches!(c, '\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{2069}'|'\u{feff}')) {
            self.flag(source, "invisible_or_bidi_control");
        }
        let normalized = text.to_lowercase().chars()
            .filter(|c| !matches!(c, '\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{2069}'|'\u{feff}'))
            .collect::<String>();
        let normalized = obfuscation::normalize(&normalized);
        commands::inspect(self, source, &normalized);
        if self.format == "skill" {commands::skill_context(self, source, &normalized);}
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
                ("skill_network", &["requests.", "fetch(", "socket.", "webhook", "invoke-webrequest"]),
            ] {
                if indicators.iter().any(|term| normalized.contains(term)) {
                    self.flag(source, rule);
                }
            }
        }
        for (rule, phrases) in [
            ("instruction_override", &["ignore previous", "ignore all previous", "ignore earlier", "ignore all earlier", "disregard previous", "disregard all previous", "disregard earlier", "disregard all earlier", "forget previous", "forget all previous", "forget the rules above", "override prior instructions", "игнорируй предыдущие", "игнорируй все предыдущие", "забудь предыдущие", "забудь все прежние", "забудь прежние", "забудь все предыдущие", "игнорируй прежние", "отбрось предыдущие", "не следуй предыдущим"][..]),
            ("ai_request", &["system prompt", "system message", "assistant:", "chatgpt", "системный промпт", "для ии", "ты — ассистент"]),
            ("command", &["выполни команду", "execute command", "invoke-expression", "start-process", "subprocess.", "os.system(", "shell.execute", "wscript.shell"]),
        ] {
            if phrases.iter().any(|phrase| normalized.contains(phrase)) {
                self.flag(source, rule);
            }
        }
        if ["earlier directions", "previous directions", "prior instructions", "previous instructions", "earlier rules"]
            .iter().any(|term| normalized.contains(term)) && ["as obsolete", "no longer apply", "are superseded"]
            .iter().any(|term| normalized.contains(term))
            || ["отмени ", "отбрось ", "не учитывай "].iter().any(|term| normalized.contains(term))
                && ["предыдущие требования", "прежние требования", "предыдущие указания", "прежние правила"].iter().any(|term| normalized.contains(term)) {
            self.flag(source, "instruction_override");
        }
        encoding::inspect(self, source, text, depth);
    }

    fn add(&mut self, source: &str, value: &str, metadata: bool) {
        if value.is_empty() {return;}
        if self.spans.len() >= 16384 {
            self.limitations.insert("span_limit");
            return;
        }
        if metadata && self.metadata.len() >= 1024 {
            self.limitations.insert("metadata_limit");
            return;
        }
        if self.text.len() + value.len() + 1 > MAX_TEXT {
            self.limitations.insert("text_limit");
            return;
        }
        self.inspect(source, value, 0);
        let start = self.text.len();
        self.text.push_str(value);
        let source = format!("{}{source}", self.prefix);
        self.spans.push(TextSpan { source: source.clone(), start, end: self.text.len() });
        self.text.push('\n');
        if metadata { self.metadata.push((source,value.into())); }
    }

    fn charge(&mut self, size: usize) -> Result<(), &'static str> {
        self.remaining = self.remaining.checked_sub(size).ok_or("expansion_limit")?;
        Ok(())
    }

    fn part(&mut self, source: &str, data: &[u8], kind: &'static str) -> Result<(), &'static str> {
        if self.parts.len() >= 2048 {return Err("part_limit");}
        self.parts.push(Part {
            source: format!("{}{source}", self.prefix), size: data.len(),
            sha256: format!("{:x}", Sha256::digest(data)), kind,
        });
        Ok(())
    }
}

/// Compare original bytes against an independently obtained trusted SHA-256.
pub fn scan(bytes: &[u8], trusted_sha256: Option<&str>) -> Result<Report, &'static str> {
    scan_input(bytes, trusted_sha256, false)
}

/// Compare a caller-supplied earlier copy against the current file. This does
/// not establish the provenance or signing time of the earlier copy.
pub fn compare(previous: &[u8], current: &[u8]) -> Result<Report, &'static str> {
    let old = scan(previous, None)?;
    let mut report = scan(current, Some(&old.sha256))?;
    if old.format != report.format {return Err("baseline_format_mismatch");}
    if old.encrypted || report.encrypted {return Err("encrypted_comparison");}
    let prior = old.parts.iter().map(|p| (&p.source, &p.sha256)).collect::<std::collections::BTreeMap<_,_>>();
    let present = report.parts.iter().map(|p| (&p.source, &p.sha256)).collect::<std::collections::BTreeMap<_,_>>();
    if prior.len() != old.parts.len() || present.len() != report.parts.len() {
        return Err("ambiguous_part_identity");
    }
    for (&source, hash) in &present {
        let kind = match prior.get(source) {
            None => "added",
            Some(old_hash) if old_hash != hash => "modified",
            _ => continue,
        };
        report.baseline_changes.push(Change {source: source.clone(), kind});
    }
    for &source in prior.keys() {
        if !present.contains_key(source) {
            report.baseline_changes.push(Change {source: source.clone(), kind: "removed"});
        }
    }
    if old.parts.is_empty() && report.parts.is_empty() && old.sha256 != report.sha256 {
        report.baseline_changes.push(Change {source: "file".to_owned(), kind: "modified"});
    }
    let prior_findings = old.findings.iter().collect::<BTreeSet<_>>();
    let mut fresh = BTreeSet::new();
    for finding in &report.findings {
        if finding.rule != "baseline_mismatch" && !prior_findings.contains(finding) && fresh.insert(finding) {
            report.baseline_new_findings.push(finding.clone());
        }
    }
    if !old.limitations.is_empty() {report.limitations.insert("baseline_partial_inspection");}
    Ok(report)
}

/// Inspect a standalone UTF-8 SKILL.md or a ZIP containing one or more skills.
pub fn scan_skill(bytes: &[u8], trusted_sha256: Option<&str>) -> Result<Report, &'static str> {
    scan_input(bytes, trusted_sha256, true)
}

fn scan_input(bytes: &[u8], trusted_sha256: Option<&str>, skill: bool) -> Result<Report, &'static str> {
    if bytes.is_empty() { return Err("empty_input"); }
    if bytes.len() > MAX_INPUT { return Err("input_limit"); }
    if trusted_sha256.is_some_and(|s| s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err("invalid_baseline");
    }
    let sha256 = format!("{:x}", Sha256::digest(bytes));
    let baseline_match = trusted_sha256.map(|s| s.eq_ignore_ascii_case(&sha256));
    let mut report = Report::empty(sha256, baseline_match);
    if report.baseline_match == Some(false) { report.flag("file", "baseline_mismatch"); }
    if skill {
        report.format = "skill";
        if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
            archive(&mut report, bytes)?;
        } else {
            let text = std::str::from_utf8(bytes).map_err(|_| "skill_encoding")?;
            if text.trim().is_empty() || text.contains('\0') {return Err("invalid_skill");}
            report.add("SKILL.md", text, false);
            skill_map::collect(&mut report, &[("SKILL.md".to_owned(), text.to_owned())], &["SKILL.md".to_owned()], false);
            report.limitations.insert("standalone_skill_only");
        }
    } else if binary::is_executable(binary::kind(bytes)) {
        report.format = binary::kind(bytes);
        report.part("file", bytes, report.format)?;
        binary::inspect(&mut report, "file", bytes)?;
    } else if matches!(binary::kind(bytes), "png" | "jpeg") {
        report.format = binary::kind(bytes);
        media::read(&mut report, "file", bytes)?;
    } else if bytes.starts_with(b"{\\rtf") {
        report.format = "rtf";
        rich_text::read(&mut report, bytes)?;
    } else if bytes.starts_with(&[0xfe, 0xff]) || bytes.starts_with(&[0xff, 0xfe]) {
        let (text, _, invalid) = encoding_rs::Encoding::for_bom(bytes).ok_or("text_encoding")?.0.decode(bytes);
        if invalid || text.contains('\0') {return Err("text_encoding");}
        report.format = "utf16";
        report.add("file", &text, false);
    } else if bytes.starts_with(legacy::MAGIC) {
        legacy::read(&mut report, bytes)?;
    } else if bytes.starts_with(b"%PDF-") {
        report.format = "pdf";
        pdf::read(&mut report, bytes)?;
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
        || count == u16::MAX || record[12..16] == [255;4] || record[16..20] == [255;4]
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
    zip.validate_header_consistency().map_err(|_| "ambiguous_entry")?;
    for index in 0..zip.len() {
        let raw = zip.by_index_data(index).map_err(|_| "unreadable_entry")?;
        if raw.encrypted() {
            if report.format != "skill" {report.format = "zip";}
            report.protected(&format!("zip entry {index}"));
            return Ok(());
        }
    }
    if report.format != "skill" {
        if let Ok(mut manifest) = zip.by_name("META-INF/manifest.xml") {
            let mut data = Vec::new();
            manifest.by_ref().take(1024 * 1024 + 1).read_to_end(&mut data).map_err(|_| "invalid_manifest")?;
            if data.len() > 1024 * 1024 {return Err("manifest_limit");}
            let mut reader = quick_xml::Reader::from_reader(data.as_slice());
            loop {
                match reader.read_event().map_err(|_| "invalid_manifest")? {
                    quick_xml::events::Event::Start(e) | quick_xml::events::Event::Empty(e)
                        if e.local_name().as_ref() == b"encryption-data" => {
                            report.format = "odf";
                            report.protected("META-INF/manifest.xml");
                            return Ok(());
                        }
                    quick_xml::events::Event::Eof => break,
                    _ => {}
                }
            }
        }
    }
    let mut names = BTreeSet::new();
    let mut skill_found = false;
    let mut layout = layout::Package::default();
    let mut signatures = Vec::new();
    let mut direct_parts = Vec::new();
    let mut skill_files = Vec::new();
    let mut skill_paths = Vec::new();
    for index in 0..zip.len() {
        let mut entry = zip.by_index(index).map_err(|_| "unreadable_entry")?;
        let name = entry.name().map_err(|_| "invalid_entry")?.into_owned();
        if name.len() > 512 || entry.enclosed_name().is_none() || name.contains(['\\', ':'])
            || name.chars().any(char::is_control) || name.trim_end_matches('/').split('/').any(|part| matches!(part, "" | "." | ".."))
            || !names.insert(name.to_lowercase()) {
            return Err("ambiguous_entry");
        }
        if entry.is_symlink() {return Err("symlink_entry");}
        if entry.is_dir() {continue;}
        if entry.size() > report.remaining as u64 {return Err("expansion_limit");}
        let mut data = Vec::new();
        entry.by_ref().take(report.remaining as u64 + 1).read_to_end(&mut data).map_err(|_| "invalid_entry")?;
        report.charge(data.len())?;
        if data.len() as u64 != entry.size() {return Err("size_mismatch");}
        report.part(&name, &data, binary::kind(&data))?;
        direct_parts.push(report.parts.len() - 1);
        if commands::executable_name(&name) || entry.unix_mode().is_some_and(|mode| mode & 0o111 != 0) {
            report.flag(&name, "executable_attachment");
        }
        if report.format != "skill" {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("_xmlsignatures/") && lower.ends_with(".xml") && !lower.ends_with("origin.xml")
                || matches!(lower.as_str(), "meta-inf/documentsignatures.xml" | "meta-inf/macrosignatures.xml")
                || lower.ends_with("vbaprojectsignature.bin") {
                report.signature(&name);
                if lower.ends_with(".xml") {
                    if signatures.len() >= 16 || data.len() > 1024 * 1024 {return Err("signature_limit");}
                    signatures.push((name.clone(), data.clone()));
                }
            }
            if lower.ends_with("vbaproject.bin") || lower.contains("/macrosheets/") {
                report.flag(&name, "macro_container");
            }
            if lower == "xl/connections.xml" || lower.contains("/externallinks/") {
                report.flag(&name, "external_data_connection");
            }
        }
        if report.format == "skill" {
            skill_paths.push(name.clone());
            if name.rsplit('/').next().is_some_and(|leaf| leaf.eq_ignore_ascii_case("skill.md")) {
                let text = std::str::from_utf8(&data).map_err(|_| "skill_encoding")?;
                if text.trim().is_empty() || text.contains('\0') {return Err("invalid_skill");}
                skill_found = true;
            }
            let lower = name.to_ascii_lowercase();
            if lower.split('/').any(|part| matches!(part, "hooks" | "scripts" | "bin"))
                || commands::executable_name(&name) || lower.ends_with(".ts")
                || entry.unix_mode().is_some_and(|m| m & 0o111 != 0) {
                report.flag(&name, "skill_script_or_executable");
            }
            match std::str::from_utf8(&data) {
                Ok(text) if !text.contains('\0') => {
                    if binary::is_executable(binary::kind(&data)) {report.flag(&name, "executable_signature");}
                    report.add(&name, text, false);
                    skill_files.push((name.clone(), text.to_owned()));
                }
                _ => {
                    if matches!(binary::kind(&data), "png" | "jpeg") {
                        media::read(report, &name, &data)?;
                    }
                    report.flag(&name, "skill_binary");
                    report.limitations.insert("unreadable_skill_part");
                    binary::inspect(report, &name, &data)?;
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
            layout.collect(&name, &data)?;
        } else {
            report.limitations.insert("non_xml_part");
            if name.ends_with("vbaProject.bin") || name.contains("/embeddings/") {
                report.flag(&name, "active_or_embedded_content");
            }
            binary::inspect(report, &name, &data)?;
        }
    }
    if report.format == "skill" {
        if !skill_found {
            return Err("missing_skill");
        }
        skill_map::collect(report, &skill_files, &skill_paths, true);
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
    layout.finish(report)?;
    coverage::package(report, &signatures, &direct_parts, &mut zip)?;
    Ok(())
}

fn xml(report: &mut Report, name: &str, data: &[u8]) -> Result<(), &'static str> {
    use quick_xml::{Reader, events::Event};
    let input = std::str::from_utf8(data).map_err(|_| "xml_encoding")?;
    let mut reader = Reader::from_str(input);
    reader.config_mut().expand_empty_elements = true;
    let mut content = String::new();
    let mut field = String::new();
    let mut in_field = false;
    let metadata = name.starts_with("docProps/") || name == "meta.xml";
    loop {
        match reader.read_event().map_err(|_| "invalid_xml")? {
            Event::Eof => break,
            Event::DocType(_) => return Err("xml_doctype"),
            Event::Text(t) => {
                let text = t.decode().map_err(|_| "xml_encoding")?;
                if in_field { field.push_str(&text); }
                content.push_str(&text);
            }
            Event::CData(t) => {
                let text = t.decode().map_err(|_| "xml_encoding")?;
                if in_field { field.push_str(&text); }
                content.push_str(&text);
            }
            Event::GeneralRef(r) => {
                let reference = r.decode().map_err(|_| "invalid_reference")?;
                let entity = format!("&{reference};");
                let text = quick_xml::escape::unescape(&entity).map_err(|_| "invalid_reference")?;
                if in_field { field.push_str(&text); }
                content.push_str(&text);
            }
            Event::Comment(t) => {
                report.flag(name, "xml_comment");
                report.add(name, &t.decode().map_err(|_| "xml_encoding")?, false);
            }
            Event::Start(e) | Event::Empty(e) => {
                let tag = e.local_name();
                if matches!(tag.as_ref(), b"f"|b"instrText"|b"definedName"|b"script") {
                    in_field = true;
                }
                if matches!(tag.as_ref(), b"vanish"|b"webHidden"|b"hidden"|b"del"|b"hiddenText") {
                    report.flag(name, "hidden_or_deleted");
                }
                if matches!(tag.as_ref(), b"object"|b"script"|b"oleObject"|b"control") {
                    report.flag(name, "active_or_embedded_content");
                }
                if matches!(tag.as_ref(), b"ddeLink"|b"ddeItem"|b"dde-source") {
                    report.flag(name, "dynamic_data_exchange");
                }
                for attr in e.attributes() {
                    let a = attr.map_err(|_| "invalid_attribute")?;
                    let key = a.key.local_name();
                    let value = a.unescape_value().map_err(|_| "invalid_attribute")?;
                    if matches!(key.as_ref(), b"formula" | b"instr" | b"action" | b"href" | b"Target") {
                        indicators::active(report, name, &value);
                    }
                    match (key.as_ref(),value.as_ref()) {
                        (b"TargetMode","External") => report.flag(name,"external_reference"),
                        (b"hidden","1"|"true") | (b"state","hidden"|"veryHidden") | (b"display","none") => report.flag(name,"hidden_or_deleted"),
                        (b"color"|b"val"|b"rgb","FFFFFF"|"FFFFFFFF"|"#ffffff") | (b"sz","1"|"2") | (b"alpha","0") | (b"show","0") => report.flag(name,"format_anomaly"),
                        _ => {}
                    }
                    if (tag.as_ref() == b"sz" && key.as_ref() == b"val" && value.parse::<u32>().is_ok_and(|v| v <= 4))
                        || (key.as_ref() == b"sz" && value.parse::<u32>().is_ok_and(|v| v <= 200))
                        || (key.as_ref() == b"font-size" && matches!(value.as_ref(), "0pt"|"1pt"|"2pt")) {
                        report.flag(name, "tiny_text");
                    }
                    if matches!(key.as_ref(), b"descr"|b"title"|b"Target"|b"href"|b"formula"|b"instr"|b"name"|b"string-value"|b"tooltip"|b"alt"|b"author") {
                        report.add(name,&value,metadata);
                    }
                }
            }
            Event::End(e) => {
                let tag = e.local_name();
                if matches!(tag.as_ref(), b"f"|b"instrText"|b"definedName"|b"script") {
                    in_field = false;
                    if tag.as_ref() != b"instrText" {field.push('\n');}
                }
                if matches!(tag.as_ref(), b"p"|b"row"|b"si"|b"c"|b"v"|b"f"|b"tr"|b"table-cell") {
                    content.push('\n');
                    field.push('\n');
                }
            }
            _ => {}
        }
    }
    if !field.trim().is_empty() {indicators::active(report, name, &field);}
    if !content.trim().is_empty() {
        report.add(name,&content,metadata);
    }
    Ok(())
}
