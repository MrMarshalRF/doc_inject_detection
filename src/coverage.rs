use super::{Finding, Report, Signer};
use base64::{engine::general_purpose::STANDARD, Engine};
use cms::{content_info::ContentInfo, signed_data::SignedData};
use der::{asn1::OctetString, Decode, Encode, SliceReader};
use lopdf::{Dictionary, Document, Object};
use quick_xml::{events::Event, Reader};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet};

/// Coverage and cryptographic checks without a certificate trust decision.
#[derive(Debug, Serialize, Default)]
pub struct SignatureCoverage {
    pub source: String,
    pub status: &'static str,
    /// Half-open byte intervals, relative to the containing PDF.
    pub ranges: Vec<[usize; 2]>,
    pub revision_end: Option<usize>,
    pub appended_bytes: Option<usize>,
    pub covered_sha256: Option<String>,
    pub content_digest: &'static str,
    pub signers: Vec<Signer>,
    pub changes: Vec<Change>,
    pub structural_changes: Vec<Change>,
    pub new_findings: Vec<Finding>,
    pub findings_in_changed_objects: Vec<Finding>,
    pub added_links: Vec<super::PageLink>,
    pub removed_links: Vec<super::PageLink>,
    pub object_revisions: Vec<super::ObjectRevision>,
    pub references: Vec<Reference>,
    pub unreferenced_parts: Vec<String>,
    pub authenticated_parts: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Change {
    pub source: String,
    pub kind: &'static str,
}

#[derive(Debug, Serialize, Default)]
pub struct Reference {
    pub uri: String,
    /// Distinguishes a direct SignedInfo reference from an unverified manifest.
    pub origin: &'static str,
    pub digest_method: String,
    pub status: &'static str,
    pub transforms: Vec<String>,
    /// Digest match bound to a verified SignedInfo, including a checked
    /// same-document reference for Manifest entries.
    pub authenticated: bool,
}

fn checked_ranges(dict: &Dictionary, bytes: &[u8]) -> Option<[[usize; 2]; 2]> {
    let range = dict.get(b"ByteRange").ok()?.as_array().ok()?;
    let [a, b, c, d] = range.as_slice() else {return None};
    let number = |v: &Object| usize::try_from(v.as_i64().ok()?).ok();
    let (a, b, c, d) = (number(a)?, number(b)?, number(c)?, number(d)?);
    let end = c.checked_add(d)?;
    if a != 0 || b == 0 || b >= c || d == 0 || end > bytes.len() || c - b > 2 * 1024 * 1024 {
        return None;
    }
    let gap = bytes.get(b..c)?.strip_prefix(b"<")?.strip_suffix(b">")?;
    let mut packed = Vec::with_capacity(gap.len() / 2);
    let mut high = None;
    for &ch in gap {
        if ch.is_ascii_whitespace() {continue;}
        let digit = char::from(ch).to_digit(16)? as u8;
        if let Some(nibble) = high.take() {packed.push(nibble << 4 | digit);} else {high = Some(digit);}
    }
    if high.is_some() || packed.is_empty() || packed != dict.get(b"Contents").ok()?.as_str().ok()? {
        return None;
    }
    if !bytes[..end].trim_ascii_end().ends_with(b"%%EOF") {return None;}
    Some([[0, b], [c, end]])
}

pub(super) fn digest(algorithm: &str, first: &[u8], second: &[u8]) -> Option<Vec<u8>> {
    fn hash<D: Digest>(first: &[u8], second: &[u8]) -> Vec<u8> {
        let mut hasher = D::new();
        hasher.update(first);
        hasher.update(second);
        hasher.finalize().to_vec()
    }
    match algorithm {
        "2.16.840.1.101.3.4.2.1" | "http://www.w3.org/2001/04/xmlenc#sha256" => Some(hash::<Sha256>(first, second)),
        "2.16.840.1.101.3.4.2.2" | "http://www.w3.org/2001/04/xmldsig-more#sha384" => Some(hash::<Sha384>(first, second)),
        "2.16.840.1.101.3.4.2.3" | "http://www.w3.org/2001/04/xmlenc#sha512" => Some(hash::<Sha512>(first, second)),
        _ => None,
    }
}

fn cms_digest(dict: &Dictionary, first: &[u8], second: &[u8], signers: &mut Vec<Signer>) -> Option<bool> {
    let subfilter = dict.get(b"SubFilter").ok()?.as_name().ok()?;
    if !matches!(subfilter, b"adbe.pkcs7.detached" | b"ETSI.CAdES.detached") {return None;}
    let contents = dict.get(b"Contents").ok()?.as_str().ok()?;
    if contents.len() > 256 * 1024 {return None;}
    let mut reader = SliceReader::new(contents).ok()?;
    let info = ContentInfo::decode(&mut reader).ok()?;
    let trailing = &contents[usize::try_from(der::Reader::position(&reader)).ok()?..];
    if trailing.iter().any(|v| *v != 0) || info.content_type.to_string() != "1.2.840.113549.1.7.2" {return None;}
    let signed = info.content.decode_as::<SignedData>().ok()?;
    if signed.to_der().ok()?.as_slice() != info.content.to_der().ok()?.as_slice() {return None;}
    if signed.encap_content_info.econtent.is_some() || signed.encap_content_info.econtent_type.to_string() != "1.2.840.113549.1.7.1" {
        return None;
    }
    let infos = signed.signer_infos.0.as_slice();
    if infos.is_empty() || infos.len() > 8 {return None;}
    let mut mismatch = false;
    let mut incomplete = false;
    let direct_content = infos.iter().any(|signer| signer.signed_attrs.is_none()).then(|| [first, second].concat());
    for signer in infos {
        let mut result = super::signature::verify_cms(&signed, signer, direct_content.as_deref());
        if signer.signed_attrs.is_none() {
            // No messageDigest attribute exists. The signature verifies the
            // detached bytes themselves, not a separate digest declaration.
            incomplete = true;
            signers.push(result);
            continue;
        }
        let matched = (|| {
            let attrs = signer.signed_attrs.as_ref()?;
            let mut values = attrs.iter().filter(|a| a.oid.to_string() == "1.2.840.113549.1.9.4");
            let attribute = values.next()?;
            if values.next().is_some() || attribute.values.len() != 1 {return None;}
            let expected = attribute.values.iter().next()?.decode_as::<OctetString>().ok()?;
            let actual = digest(&signer.digest_alg.oid.to_string(), first, second)?;
            Some(expected.as_bytes() == actual)
        })();
        result.digest_status = match matched {
            Some(true) => "match",
            Some(false) => {mismatch = true; "mismatch"}
            None => {incomplete = true; "unsupported_or_missing"}
        };
        signers.push(result);
    }
    if mismatch {Some(false)} else if incomplete {None} else {Some(true)}
}

fn record_status(report: &mut Report, source: &str, signers: &[Signer]) {
    if signers.is_empty() {
        report.limitations.insert("signature_verification_unavailable");
    }
    for signer in signers {
        for &warning in &signer.profile_warnings {
            report.flag(source, warning);
        }
        match signer.signature_status {
            "valid" => {}
            "invalid" | "invalid_signed_attributes" | "invalid_certificate" | "invalid_xml_signature" => {
                report.flag(source, "invalid_cryptographic_signature");
            }
            _ => {report.limitations.insert("signature_verification_unavailable");}
        }
    }
}

pub(super) fn pdf(report: &mut Report, bytes: &[u8], doc: &Document, first_finding: usize) -> Result<(), &'static str> {
    let mut compared = 0usize;
    let current_findings = report.findings[first_finding..].to_vec();
    for (&id, object) in &doc.objects {
        let Ok(dict) = object.as_dict() else {continue};
        if !dict.has(b"ByteRange") || !dict.has(b"Contents") {continue;}
        let source = super::pdf_map::label(id);
        report.signature(&source);
        if report.signature_coverage.len() >= 16 {
            report.limitations.insert("signature_coverage_limit");
            continue;
        }
        let mut coverage = SignatureCoverage {
            source: format!("{}{source}", report.prefix),
            status: "invalid_byte_range",
            content_digest: "not_checked",
            ..Default::default()
        };
        let Some(ranges) = checked_ranges(dict, bytes) else {
            report.flag(&source, "invalid_signature_range");
            report.signature_coverage.push(coverage);
            continue;
        };
        let first = &bytes[..ranges[0][1]];
        let second = &bytes[ranges[1][0]..ranges[1][1]];
        let end = ranges[1][1];
        coverage.ranges = ranges.into();
        coverage.revision_end = Some(end);
        coverage.appended_bytes = Some(bytes.len() - end);
        coverage.covered_sha256 = Some(format!("{:x}", Sha256::new().chain_update(first).chain_update(second).finalize()));
        coverage.content_digest = match cms_digest(dict, first, second, &mut coverage.signers) {
            Some(true) => "match",
            Some(false) => {
                report.flag(&source, "signature_digest_mismatch");
                "mismatch"
            }
            None => "unsupported_or_missing",
        };
        if !coverage.signers.is_empty() && coverage.signers.iter().all(|s| s.digest_status == "direct_signature") {
            coverage.content_digest = "direct_signature";
        }
        record_status(report, &source, &coverage.signers);
        if end == bytes.len() {
            coverage.status = "whole_revision_declared";
            super::pdf_map::compare(report, &mut coverage, report, doc, doc);
        } else {
            report.flag(&source, "pdf_bytes_after_declared_revision");
            coverage.status = "revision_unavailable";
            compared = compared.saturating_add(end);
            if compared <= super::MAX_EXPANDED && !super::indicators::pdf_encryption_marker(&bytes[..end]) {
                if let Ok(previous) = Document::load_mem(&bytes[..end]) {
                    if !previous.is_encrypted() && previous.objects.len() <= 10000 &&
                        previous.objects.get(&id) == Some(object) {
                        compare(report, &mut coverage, &bytes[..end], &previous, doc, &current_findings)?;
                    }
                }
            }
            if coverage.status == "revision_unavailable" {
                report.limitations.insert("signature_revision_unavailable");
            }
        }
        report.signature_coverage.push(coverage);
    }
    Ok(())
}

fn compare(
    report: &mut Report, coverage: &mut SignatureCoverage, previous_bytes: &[u8],
    previous: &Document, current: &Document,
    current_findings: &[Finding],
) -> Result<(), &'static str> {
    let mut earlier = Report::empty(String::new(), None);
    earlier.compare_revisions = false;
    earlier.format = "pdf";
    earlier.prefix = report.prefix.clone();
    earlier.nesting = report.nesting;
    earlier.remaining = report.remaining;
    let result = super::pdf::inspect_document(&mut earlier, previous_bytes, previous);
    report.remaining = earlier.remaining;
    if result.is_err() {
        report.limitations.insert("prior_revision_scan_incomplete");
        return Ok(());
    }
    coverage.status = "revision_compared";
    super::pdf_map::compare(report, coverage, &earlier, previous, current);
    let structural = report.pdf_objects.iter().chain(earlier.pdf_objects.iter())
        .filter(|object| object.role == "xref").map(|object| object.source.as_str()).collect::<BTreeSet<_>>();
    for (id, object) in &current.objects {
        let kind = match previous.objects.get(id) {
            None => "added",
            Some(old) if old != object => "modified",
            _ => continue,
        };
        let change = Change {source: format!("{}{}", report.prefix, super::pdf_map::label(*id)), kind};
        if structural.contains(change.source.as_str()) {coverage.structural_changes.push(change);}
        else {coverage.changes.push(change);}
    }
    for id in previous.objects.keys() {
        if !current.objects.contains_key(id) {
            let change = Change {source: format!("{}{}", report.prefix, super::pdf_map::label(*id)), kind: "removed"};
            if structural.contains(change.source.as_str()) {coverage.structural_changes.push(change);}
            else {coverage.changes.push(change);}
        }
    }
    for key in [b"Root".as_slice(), b"Info", b"Encrypt"] {
        if previous.trailer.get(key).ok() != current.trailer.get(key).ok() {
            coverage.changes.push(Change {source: format!("{}trailer /{}", report.prefix, String::from_utf8_lossy(key)), kind: "modified"});
        }
    }
    let old = earlier.findings.iter().collect::<BTreeSet<_>>();
    let mut fresh = BTreeSet::new();
    let changed = coverage.changes.iter().map(|c| c.source.as_str()).collect::<BTreeSet<_>>();
    let linked = coverage.added_links.iter().map(|link| link.target.as_str()).collect::<BTreeSet<_>>();
    let mut affected = BTreeSet::new();
    for finding in current_findings {
        let newly_linked = linked.contains(finding.source.as_str());
        if (changed.contains(finding.source.as_str()) || newly_linked) && affected.insert(finding) {
            coverage.findings_in_changed_objects.push(finding.clone());
            if finding.rule == "pdf_unreadable_stream" {
                let source = finding.source.strip_prefix(&report.prefix).unwrap_or(&finding.source);
                report.flag(source, "pdf_changed_object_unreadable");
                report.limitations.insert("post_signature_content_incomplete");
            }
        }
        if !finding.source.starts_with(&report.prefix) || old.contains(finding) && !newly_linked ||
            matches!(finding.rule, "pdf_multiple_revisions" | "pdf_bytes_after_declared_revision" | "new_findings_after_declared_revision" | "signature_digest_mismatch" | "invalid_signature_range" | "baseline_mismatch") {
            continue;
        }
        if fresh.insert(finding) {coverage.new_findings.push(finding.clone());}
    }
    if !coverage.new_findings.is_empty() {
        report.flag("file", "new_findings_after_declared_revision");
    }
    Ok(())
}

// Parse declared package references without dereferencing network or file URIs.
type References = Vec<(Reference, String)>;
fn xml_references(data: &[u8]) -> Result<Vec<References>, &'static str> {
    let mut reader = Reader::from_reader(data);
    reader.config_mut().expand_empty_elements = true;
    let mut refs = Vec::new();
    let mut groups = Vec::new();
    let mut count = 0;
    let mut in_signature = false;
    let mut depth = 0usize;
    let mut parent_tags: Vec<Vec<u8>> = Vec::new();
    let mut reference_depth = 0;
    let mut has_digest = false;
    let mut has_method = false;
    let mut active = None;
    let mut digest_value = String::new();
    let mut reading_digest = false;
    loop {
        match reader.read_event().map_err(|_| "signature_xml")? {
            Event::Eof => break,
            Event::DocType(_) => return Err("signature_xml"),
            Event::Start(e) => {
                let tag = e.local_name();
                if reading_digest {return Err("ambiguous_signature_digest");}
                depth += 1;
                if depth > 128 {return Err("signature_depth_limit");}
                if tag.as_ref() == b"Signature" {
                    if in_signature || groups.len() >= 16 {return Err("signature_limit");}
                    in_signature = true;
                }
                if tag.as_ref() == b"Reference" {
                    if !parent_tags.last().is_some_and(|p| matches!(p.as_slice(), b"SignedInfo" | b"Manifest")) {
                        return Err("ambiguous_signature_reference");
                    }
                    count += 1;
                    if !in_signature || active.is_some() || count > 1024 {return Err("signature_reference_limit");}
                    reference_depth = depth;
                    has_digest = false;
                    has_method = false;
                    let origin = if parent_tags.last().is_some_and(|p| p == b"SignedInfo") {
                        if !parent_tags.iter().rev().nth(1).is_some_and(|p| p == b"Signature") {
                            return Err("ambiguous_signature_reference");
                        }
                        "signed_info"
                    } else {"manifest"};
                    active = Some(Reference {origin, ..Default::default()});
                    digest_value.clear();
                }
                parent_tags.push(tag.as_ref().to_vec());
                if let Some(item) = &mut active {
                    if tag.as_ref() == b"DigestValue" {
                        if has_digest || depth != reference_depth + 1 {return Err("ambiguous_signature_digest");}
                        has_digest = true;
                        reading_digest = true;
                    }
                    if tag.as_ref() == b"DigestMethod" {
                        if has_method || depth != reference_depth + 1 {return Err("ambiguous_signature_digest");}
                        has_method = true;
                    }
                    if tag.as_ref() == b"Transform" {item.transforms.push(String::new());}
                    for attr in e.attributes() {
                        let attr = attr.map_err(|_| "signature_xml")?;
                        let value = attr.unescape_value().map_err(|_| "signature_xml")?;
                        if value.len() > 1024 {return Err("signature_value_limit");}
                        match (tag.as_ref(), attr.key.as_ref()) {
                            (b"Reference", b"URI") => item.uri = value.into_owned(),
                            (b"DigestMethod", b"Algorithm") => item.digest_method = value.into_owned(),
                            (b"Transform", b"Algorithm") => *item.transforms.last_mut().ok_or("signature_xml")? = value.into_owned(),
                            _ => {}
                        }
                    }
                }
            }
            Event::Text(t) if reading_digest => {
                if digest_value.len() + t.len() > 512 {return Err("signature_value_limit");}
                digest_value.push_str(&t.decode().map_err(|_| "signature_xml")?);
            }
            Event::CData(_) | Event::GeneralRef(_) if reading_digest => return Err("ambiguous_signature_digest"),
            Event::End(e) => {
                if e.local_name().as_ref() == b"DigestValue" {reading_digest = false;}
                if e.local_name().as_ref() == b"Reference" {
                    refs.push((active.take().ok_or("signature_xml")?, std::mem::take(&mut digest_value)));
                }
                if e.local_name().as_ref() == b"Signature" {
                    groups.push(std::mem::take(&mut refs));
                    in_signature = false;
                }
                depth = depth.checked_sub(1).ok_or("signature_xml")?;
                parent_tags.pop();
            }
            _ => {}
        }
    }
    if depth != 0 {return Err("signature_xml");}
    if groups.is_empty() {groups.push(Vec::new());}
    Ok(groups)
}

pub(super) fn package(report: &mut Report, signatures: &[(String, Vec<u8>)], direct_parts: &[usize],
    zip: &mut zip::ZipArchive<std::io::Cursor<&[u8]>>) -> Result<(), &'static str> {
    if signatures.is_empty() {return Ok(());}
    let prefix = report.prefix.clone();
    let parts = direct_parts.iter().filter_map(|index| {
        let p = &report.parts[*index];
        let path = p.source.strip_prefix(&prefix)?;
        Some((path.to_string(), p.sha256.clone()))
    }).collect::<BTreeMap<_,_>>();
    for (name, data) in signatures {
        let xml_signers = super::xml_signature::verify(data);
        let context = super::xml_references::Context::new(data);
        let groups = match xml_references(data) {
            Ok(groups) => groups,
            Err(_) => {
                report.flag(name, "invalid_signature_references");
                report.limitations.insert("signature_references_unavailable");
                continue;
            }
        };
        let groups_count = groups.len();
        if groups_count != xml_signers.len() {
            report.limitations.insert("signature_group_mapping_unavailable");
        }
        for (index, refs) in groups.into_iter().enumerate() {
        if report.signature_coverage.len() >= 16 {
            report.limitations.insert("signature_coverage_limit");
            return Ok(());
        }
        let mut coverage = SignatureCoverage {
            source: format!("{prefix}{name}#{}", index + 1), status: "declared_references",
            content_digest: "per_reference", ..Default::default()
        };
        let aligned = context.as_ref().is_some_and(|ctx| ctx.references_match(index, &refs.iter().map(|(r,_)| r.uri.as_str()).collect::<Vec<_>>()));
        if let Some(signer) = xml_signers.get(index).filter(|_| groups_count == xml_signers.len()) {
            coverage.signers.push(signer.clone());
        }
        record_status(report, name, &coverage.signers);
        let mut seen = BTreeSet::new();
        if refs.is_empty() {
            coverage.status = "no_references";
            report.limitations.insert("signature_references_unavailable");
        }
        for (position, (mut item, expected)) in refs.into_iter().enumerate() {
            let uri = match item.uri.split_once('?') {
                Some((path, query)) if name.starts_with("_xmlsignatures/") &&
                    query.starts_with("ContentType=") && !query.contains(['&', '?', '#']) => path,
                _ => item.uri.as_str(),
            };
            let path = uri.strip_prefix('/').unwrap_or(uri);
            item.status = if uri.starts_with('#') || uri.is_empty() {
                let bytes = context.as_ref().filter(|_| aligned).and_then(|ctx| ctx.resolve(index, position, uri, &item.transforms, report, zip, None));
                match bytes {
                    Some(data) => reference_digest(&item.digest_method, &expected, &data),
                    None => "internal_reference",
                }
            } else if path.contains([':', '\\', '%', '#', '?']) || path.split('/').any(|p| matches!(p,""|"."|"..")) {
                "unresolved_uri"
            } else if let Some(hash) = parts.get(path) {
                seen.insert(path.to_owned());
                if !item.transforms.is_empty() {
                    match context.as_ref().filter(|_| aligned).and_then(|ctx| ctx.resolve(index, position, &item.uri, &item.transforms, report, zip, Some(path))) {
                        Some(data) => reference_digest(&item.digest_method, &expected, &data),
                        None => "transform_not_checked",
                    }
                } else if item.digest_method != "http://www.w3.org/2001/04/xmlenc#sha256" {
                    "unsupported_digest"
                } else {
                    let value = expected.split_whitespace().collect::<String>();
                    match STANDARD.decode(value) {
                        Ok(bytes) if bytes.len() == 32 && format!("{:x}", Hex(&bytes)) == *hash => "match",
                        Ok(bytes) if bytes.len() == 32 => {
                            report.flag(path, "signature_part_digest_mismatch");
                            "mismatch"
                        }
                        _ => "invalid_digest",
                    }
                }
            } else {
                report.flag(path, "signature_part_missing");
                "missing"
            };
            if item.status == "mismatch" && (uri.starts_with('#') || !item.transforms.is_empty()) {
                report.flag(if uri.starts_with('#') {name} else {path}, "signature_part_digest_mismatch");
            }
            if !matches!(item.status, "match" | "mismatch") {report.limitations.insert("signature_reference_not_verified");}
            coverage.references.push(item);
        }
        if let Some(signer) = coverage.signers.first_mut() {
            let direct = coverage.references.iter().filter(|r| r.origin == "signed_info").collect::<Vec<_>>();
            signer.digest_status = if direct.iter().any(|r| matches!(r.status, "missing" | "mismatch" | "invalid_digest")) {
                "mismatch"
            } else if !direct.is_empty() && direct.iter().all(|r| r.status == "match") {
                "match"
            } else {"unsupported_or_missing"};
            if signer.signature_status == "valid" && !aligned {
                signer.digest_status = "unsupported_or_missing";
                report.limitations.insert("signature_reference_mapping_unavailable");
            } else if signer.signature_status == "valid" {
                let ids = coverage.references.iter().filter(|r| r.origin == "signed_info" && r.status == "match")
                    .filter_map(|r| r.uri.strip_prefix('#').map(str::to_owned)).collect::<Vec<_>>();
                let mut authenticated = BTreeSet::new();
                for (position, item) in coverage.references.iter_mut().enumerate() {
                    let bound = item.origin == "signed_info" || context.as_ref().is_some_and(|ctx| ctx.manifest_bound(index, position, &ids));
                    item.authenticated = item.status == "match" && bound;
                    if item.authenticated {
                        let path = item.uri.split('?').next().unwrap_or_default().trim_start_matches('/');
                        if parts.contains_key(path) && item.transforms.is_empty() {authenticated.insert(path.to_owned());}
                    }
                    if item.origin == "manifest" {
                        if !bound {
                            report.limitations.insert("manifest_reference_not_authenticated");
                        } else if matches!(item.status, "missing"|"mismatch"|"invalid_digest") {
                            signer.digest_status = "mismatch";
                        } else if !item.authenticated && signer.digest_status == "match" {
                            signer.digest_status = "unsupported_or_missing";
                        }
                    }
                }
                coverage.authenticated_parts = authenticated.into_iter().collect();
            }
        }
        for path in parts.keys() {
            if seen.contains(path) || path.starts_with("_xmlsignatures/") || signatures.iter().any(|(n,_)| n == path) {continue;}
            coverage.unreferenced_parts.push(path.clone());
        }
        report.signature_coverage.push(coverage);
        }
    }
    Ok(())
}

fn reference_digest(method: &str, expected: &str, data: &[u8]) -> &'static str {
    let Some(actual) = digest(method, data, &[]) else {return "unsupported_digest"};
    let Ok(value) = STANDARD.decode(expected.split_whitespace().collect::<String>()) else {return "invalid_digest"};
    if value.len() != actual.len() {return "invalid_digest";}
    if actual == value {"match"} else {"mismatch"}
}

struct Hex<'a>(&'a [u8]);
impl std::fmt::LowerHex for Hex<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for byte in self.0 {write!(out, "{byte:02x}")?;}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{dictionary, StringFormat};

    fn verify_sample(bytes: Vec<u8>, data: &[u8]) -> (Option<bool>, Signer) {
        let dict = dictionary! {
            "SubFilter" => "adbe.pkcs7.detached",
            "Contents" => Object::String(bytes, StringFormat::Hexadecimal),
        };
        let mut signers = Vec::new();
        let matched = cms_digest(&dict, data, b"", &mut signers);
        (matched, signers.pop().unwrap())
    }

    #[test]
    fn detached_cms_without_attributes_verifies_original_bytes() {
        let bytes = STANDARD.decode(include_str!("../tests/fixtures/direct.cms.b64").trim()).unwrap();
        let dict = dictionary! {
            "SubFilter" => "adbe.pkcs7.detached",
            "Contents" => Object::String(bytes, StringFormat::Hexadecimal),
        };
        for (second, expected) in [(b"-content".as_slice(), "valid"), (b"-changed".as_slice(), "invalid")] {
            let mut signers = Vec::new();
            let digest = cms_digest(&dict, b"fixture", second, &mut signers);
            assert_eq!(digest, None);
            assert_eq!(signers[0].signature_status, expected);
            assert_eq!(signers[0].digest_status, "direct_signature");
        }
    }

    #[test]
    fn cms_signature_and_digest_are_independent() {
        let cms = STANDARD.decode(include_str!("../tests/fixtures/sample.cms.b64").trim()).unwrap();
        let (matched, signer) = verify_sample(cms.clone(), b"fixture-content");
        assert_eq!(matched, Some(true));
        assert_eq!(signer.signature_status, "valid");
        assert_eq!(signer.algorithm, "rsa-sha256");
        assert!(signer.subject.unwrap().contains("SDK-Synthetic-Test"));
        assert_eq!(signer.certificate_sha256.unwrap().len(), 64);
        let (matched, signer) = verify_sample(cms.clone(), b"modified-content");
        assert_eq!(matched, Some(false));
        assert_eq!(signer.signature_status, "valid");
        let mut tampered = cms;
        *tampered.last_mut().unwrap() ^= 1;
        let (matched, signer) = verify_sample(tampered, b"fixture-content");
        assert_eq!(matched, Some(true));
        assert_eq!(signer.signature_status, "invalid");
        let missing = STANDARD.decode(include_str!("../tests/fixtures/nocert.cms.b64").trim()).unwrap();
        assert_eq!(verify_sample(missing, b"fixture-content").1.signature_status, "certificate_missing");
    }

    #[test]
    fn ed25519_detached_cms_requires_sha512_and_absent_parameters() {
        use cms::cert::CertificateChoices;
        use der::asn1::{Any, BitString, ObjectIdentifier};
        use ring::{rand::SystemRandom, signature::{Ed25519KeyPair, KeyPair}};

        // Only the test public key is used. The certificate wrapper is a
        // fixture, not a trusted identity or a certificate-chain test.
        let key = Ed25519KeyPair::from_pkcs8(
            Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap().as_ref(),
        ).unwrap();
        let bytes = STANDARD.decode(include_str!("../tests/fixtures/sample.cms.b64").trim()).unwrap();
        let mut envelope = ContentInfo::from_der(&bytes).unwrap();
        let mut signed: SignedData = envelope.content.decode_as().unwrap();
        let mut certs = signed.certificates.take().unwrap();
        let mut cert = certs.0.into_vec().pop().unwrap();
        let CertificateChoices::Certificate(ref mut certificate) = cert else {panic!("test certificate")};
        let spki = &mut certificate.tbs_certificate.subject_public_key_info;
        spki.algorithm.oid = ObjectIdentifier::new_unwrap("1.3.101.112");
        spki.algorithm.parameters = None;
        spki.subject_public_key = BitString::from_bytes(key.public_key().as_ref()).unwrap();
        certs.0 = [cert].try_into().unwrap();
        signed.certificates = Some(certs);

        let mut info = signed.signer_infos.0.into_vec().pop().unwrap();
        info.signature_algorithm.oid = ObjectIdentifier::new_unwrap("1.3.101.112");
        info.signature_algorithm.parameters = None;
        info.digest_alg.oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
        info.digest_alg.parameters = None;
        signed.digest_algorithms = [info.digest_alg.clone()].try_into().unwrap();
        let mut attrs = info.signed_attrs.take().unwrap().into_vec();
        let message = b"fixture-content";
        let digest = OctetString::new(Sha512::digest(message).to_vec()).unwrap();
        let attr = attrs.iter_mut().find(|a| a.oid.to_string() == "1.2.840.113549.1.9.4").unwrap();
        attr.values = [Any::encode_from(&digest).unwrap()].try_into().unwrap();
        info.signed_attrs = Some(attrs.try_into().unwrap());
        let signed_bytes = info.signed_attrs.as_ref().unwrap().to_der().unwrap();
        info.signature = OctetString::new(key.sign(&signed_bytes).as_ref()).unwrap();
        signed.signer_infos.0 = [info.clone()].try_into().unwrap();
        envelope.content = Any::encode_from(&signed).unwrap();
        let cms = envelope.to_der().unwrap();
        let (matched, signer) = verify_sample(cms.clone(), message);
        assert_eq!(matched, Some(true));
        assert_eq!(signer.signature_status, "valid");
        assert_eq!(signer.algorithm, "ed25519");
        assert!(signer.profile_warnings.is_empty());
        assert_eq!(verify_sample(cms, b"modified").0, Some(false));
        let mut legacy = info.clone();
        legacy.digest_alg.parameters = Some(Any::null());
        let result = super::super::signature::verify_cms(&signed, &legacy, None);
        assert_eq!(result.signature_status, "valid");
        assert_eq!(result.profile_warnings, ["ed25519_sha512_parameters_present"]);
        let mut invalid_cert = signed.clone();
        let mut certs = invalid_cert.certificates.take().unwrap();
        let mut cert = certs.0.into_vec().pop().unwrap();
        let CertificateChoices::Certificate(ref mut certificate) = cert else {panic!("test certificate")};
        certificate.tbs_certificate.subject_public_key_info.algorithm.parameters = Some(Any::null());
        certs.0 = [cert].try_into().unwrap();
        invalid_cert.certificates = Some(certs);
        assert_eq!(super::super::signature::verify_cms(&invalid_cert, &info, None).signature_status, "unsupported_algorithm");
        let mut invalid = info.signature.as_bytes().to_vec();
        invalid[0] ^= 1;
        info.signature = OctetString::new(invalid).unwrap();
        assert_eq!(super::super::signature::verify_cms(&signed, &info, None).signature_status, "invalid");
        info.signature_algorithm.parameters = Some(Any::null());
        assert_eq!(super::super::signature::verify_cms(&signed, &info, None).signature_status, "unsupported_algorithm");
        info.signature_algorithm.parameters = None;
        info.digest_alg.oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        assert_eq!(super::super::signature::verify_cms(&signed, &info, None).signature_status, "unsupported_algorithm");
    }
}
