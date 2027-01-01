//! Document-local evidence for PDF objects and links. An object can be
//! signed while the reference that makes it visible is added later.
use super::{Report, SignatureCoverage};
use lopdf::{Document, Object, ObjectId, xref::XrefEntry};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn label(id: ObjectId) -> String {
    if id.1 == 0 {format!("object {}", id.0)} else {format!("object {} {}", id.0, id.1)}
}

#[derive(Debug, Serialize)]
pub struct PdfObject {
    pub source: String,
    pub number: u32,
    pub generation: u16,
    pub role: &'static str,
    pub offset: Option<usize>,
    pub container: Option<u32>,
    pub pages: Vec<u32>,
    pub text_spans: Vec<usize>,
    pub decoded_entries: Vec<usize>,
    pub findings: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PageLink {
    pub page: u32,
    pub owner: String,
    pub target: String,
    pub relation: &'static str,
    pub resource: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ObjectRevision {
    pub source: String,
    pub object_state: &'static str,
    pub pages_before: Vec<u32>,
    pub pages_after: Vec<u32>,
    pub offset_before: Option<usize>,
    pub offset_after: Option<usize>,
}

fn location(doc: &Document, id: ObjectId) -> (Option<usize>, Option<u32>) {
    match doc.reference_table.get(id.0) {
        Some(XrefEntry::Normal {offset, generation}) if *generation == id.1 => (Some(*offset as usize), None),
        Some(XrefEntry::Compressed {container, ..}) if id.1 == 0 => {
            let offset = match doc.reference_table.get(*container) {
                Some(XrefEntry::Normal {offset, ..}) => Some(*offset as usize),
                _ => None,
            };
            (offset, Some(*container))
        }
        _ => (None, None),
    }
}

/// Recognize only streams at offsets used by the parsed xref chain. A claim
/// of /Type /XRef alone cannot suppress inspection of an arbitrary payload.
fn previous_from_dictionary(dict: &[u8], stream: bool) -> Option<usize> {
    let dict = dict.trim_ascii().strip_prefix(b"<<")?.strip_suffix(b">>")?;
    // Only accept the plain trailer subset. Ambiguous strings, comments,
    // escaped names and nested dictionaries cannot establish XRef provenance.
    if dict.iter().any(|b| matches!(b, b'(' | b')' | b'%' | b'#'))
        || dict.windows(2).any(|v| matches!(v, b"<<" | b">>")) {
        return None;
    }
    let number = |data: &[u8]| -> Option<usize> {
        let digits = data.trim_ascii_start();
        let size = digits.iter().take_while(|b| b.is_ascii_digit()).count();
        std::str::from_utf8(&digits[..size]).ok()?.parse().ok()
    };
    let mut depth = 0usize;
    let mut previous = None;
    let mut at_key = false;
    let mut xref = false;
    let mut type_key = false;
    for field in dict.split(|v| v.is_ascii_whitespace()).filter(|v| !v.is_empty()) {
        if depth == 0 && type_key {
            xref = field == b"/XRef";
            type_key = false;
        }
        if depth == 0 && field == b"/Type" {type_key = true;}
        if at_key {
            if !field.iter().all(u8::is_ascii_digit) {return None;}
            previous = number(field);
            at_key = false;
        } else if depth == 0 && field == b"/Prev" {
            if previous.is_some() {return None;}
            at_key = true;
        }
        for byte in field {
            if *byte == b'[' {depth += 1;}
            if *byte == b']' {depth = depth.checked_sub(1)?;}
        }
    }
    if depth != 0 || at_key || stream && !xref {return None;}
    previous
}

fn classic_previous(bytes: &[u8], at: usize) -> Option<usize> {
    let data = bytes.get(at..)?.strip_prefix(b"xref")?;
    let data = &data[..data.len().min(2 * 1024 * 1024)];
    let end = data.windows(9).position(|s| s == b"startxref")?;
    let trailer = data[..end].windows(7).position(|s| s == b"trailer")?;
    let declared = data[end + 9..].trim_ascii_start().split(|b| b.is_ascii_whitespace()).next()?;
    if std::str::from_utf8(declared).ok()?.parse::<usize>().ok()? != at {return None;}
    previous_from_dictionary(&data[trailer + 7..end], false)
}

// Writers may omit the final XRef stream itself from /Index. The loader has
// already located startxref, but that stream then has no entry in objects.
// Follow only a plain XRef header at the loader's exact offset.
fn unindexed_previous(bytes: &[u8], at: usize) -> Option<usize> {
    let data = bytes.get(at..)?;
    let data = &data[..data.len().min(64 * 1024)];
    let start = data.windows(2).position(|s| s == b"<<")?;
    let header = data[..start].split(|b| b.is_ascii_whitespace()).filter(|s| !s.is_empty()).collect::<Vec<_>>();
    if header.len() != 3 || header[2] != b"obj" || !header[..2].iter().all(|s| s.iter().all(u8::is_ascii_digit)) {
        return None;
    }
    let end = data[start..].windows(6).position(|s| s == b"stream")? + start;
    let dict = &data[start..end];
    let has_key = |key: &[u8]| dict.split(|v| v.is_ascii_whitespace() || *v == b'[').any(|part| part == key);
    if !has_key(b"/W") || !has_key(b"/Size") {return None;}
    previous_from_dictionary(dict, true)
}

#[cfg(test)]
mod tests {
    use super::{classic_previous, unindexed_previous};
    #[test]
    fn only_top_level_prev_is_a_reference() {
        assert_eq!(classic_previous(b"xref\ntrailer << /Size 7 /Prev 28 >>\nstartxref\n0", 0), Some(28));
        assert_eq!(classic_previous(b"xref\ntrailer << /Other [ /Prev 28 ] >>\nstartxref\n0", 0), None);
        assert_eq!(classic_previous(b"xref\ntrailer << /Info (/Prev 28) >>\nstartxref\n0", 0), None);
    }

    #[test]
    fn unindexed_xref_requires_a_structural_header() {
        let data = b"42 0 obj<< /Type /XRef /W [1 4 1] /Size 43 /Prev 107622 >>\nstream\n";
        assert_eq!(unindexed_previous(data, 0), Some(107622));
        assert_eq!(unindexed_previous(b"42 0 obj<< /Type /Form /W [1 4 1] /Size 43 /Prev 22 >>\nstream\n", 0), None);
    }
}

pub(super) fn xrefs(doc: &Document, bytes: &[u8]) -> BTreeSet<ObjectId> {
    let mut offsets = BTreeMap::new();
    for (&id, object) in &doc.objects {
        let Ok(stream) = object.as_stream() else {continue};
        if stream.dict.has_type(b"XRef") && stream.dict.has(b"W") && stream.dict.has(b"Size") {
            if let (Some(at), None) = location(doc, id) {offsets.insert(at, id);}
        }
    }
    let mut result = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut at = doc.xref_start;
    for _ in 0..128 {
        if !visited.insert(at) {break;}
        let Some(&id) = offsets.get(&at) else {
            let Some(previous) = classic_previous(bytes, at)
                .or_else(|| (at == doc.xref_start).then(|| unindexed_previous(bytes, at)).flatten()) else {break};
            at = previous;
            continue;
        };
        result.insert(id);
        let Some(next) = doc.objects.get(&id).and_then(|o| o.as_stream().ok())
            .and_then(|s| s.dict.get(b"Prev").ok()).and_then(|v| v.as_i64().ok())
            .and_then(|n| usize::try_from(n).ok()) else {break};
        // Linearized PDFs may point to a physically later xref. The visited
        // set and iteration limit guard cycles, not the order of offsets.
        if next >= bytes.len() {break;}
        at = next;
    }
    result
}

fn add_link(
    links: &mut BTreeSet<PageLink>, prefix: &str, page: u32,
    owner: ObjectId, target: ObjectId, relation: &'static str, resource: Option<String>,
) {
    links.insert(PageLink {page, owner: format!("{prefix}{}", label(owner)),
        target: format!("{prefix}{}", label(target)), relation, resource});
}

fn resources(doc: &Document, page: ObjectId) -> Option<&lopdf::Dictionary> {
    let mut id = page;
    let mut visited = BTreeSet::new();
    for _ in 0..64 {
        if !visited.insert(id) {return None;}
        let dict = doc.get_dictionary(id).ok()?;
        if let Ok(value) = dict.get(b"Resources") {
            return doc.dereference(value).ok()?.1.as_dict().ok();
        }
        id = dict.get(b"Parent").ok()?.as_reference().ok()?;
    }
    None
}

fn form_id(doc: &Document, resources: &lopdf::Dictionary, name: &[u8]) -> Option<ObjectId> {
    let dict = doc.dereference(resources.get(b"XObject").ok()?).ok()?.1.as_dict().ok()?;
    let (id, _) = doc.dereference(dict.get(name).ok()?).ok()?;
    id
}

fn collect_links(
    report: &mut Report, doc: &Document, page_sources: &BTreeMap<u32, Vec<ObjectId>>,
    draws: &BTreeMap<ObjectId, Vec<Vec<u8>>>,
) -> BTreeSet<PageLink> {
    let mut links = BTreeSet::new();
    let mut budget = 16384usize;
    for (page, page_id) in doc.get_pages() {
        let mut queue = Vec::new();
        if let Some(streams) = page_sources.get(&page) {
            for &id in streams {
                add_link(&mut links, &report.prefix, page, page_id, id, "contents", None);
                queue.push((id, resources(doc, page_id)));
            }
        }
        let mut visited = BTreeSet::new();
        while let Some((owner, inherited)) = queue.pop() {
            if !visited.insert((owner, inherited.map(std::ptr::from_ref))) {continue;}
            let Some(names) = draws.get(&owner) else {continue};
            let own = doc.get_dictionary(owner).ok().and_then(|d| d.get(b"Resources").ok())
                .and_then(|v| doc.dereference(v).ok()).and_then(|(_, v)| v.as_dict().ok());
            let Some(resources) = own.or(inherited) else {continue};
            for name in names {
                if budget == 0 {report.limitations.insert("pdf_link_limit");break;}
                budget -= 1;
                if let Some(target) = form_id(doc, resources, name) {
                    add_link(&mut links, &report.prefix, page, owner, target, "draw", Some(String::from_utf8_lossy(name).into_owned()));
                    queue.push((target, Some(resources)));
                }
            }
        }
        let Ok(dict) = doc.get_dictionary(page_id) else {continue};
        let mut actions = vec![(page_id, dict, 0usize)];
        let mut seen = BTreeSet::new();
        while let Some((owner, dict, depth)) = actions.pop() {
            if depth > 24 || budget == 0 {
                report.limitations.insert("pdf_link_limit");
                break;
            }
            if !seen.insert((owner, std::ptr::from_ref(dict))) {continue;}
            for (key, relation) in [(b"Annots".as_slice(), "annotation"), (b"A", "action"), (b"AA", "additional_action"), (b"Next", "next_action"), (b"JS", "script")] {
                let Ok(value) = dict.get(key) else {continue};
                let Ok((id, obj)) = doc.dereference(value) else {continue};
                let targets: Vec<&Object> = if let Ok(array) = obj.as_array() {
                    array.iter().take(budget + 1).collect()
                } else if key == b"AA" {
                    obj.as_dict().ok().into_iter().flat_map(|d| d.iter()).map(|(_, v)| v).take(budget + 1).collect()
                } else {vec![value]};
                if let Some(array_id) = id.filter(|_| obj.as_array().is_ok() || key == b"AA") {
                    add_link(&mut links, &report.prefix, page, owner, array_id, relation, None);
                }
                for item in targets {
                    if budget == 0 {report.limitations.insert("pdf_link_limit");break;}
                    budget -= 1;
                    let Ok((target, resolved)) = doc.dereference(item) else {continue};
                    if let Some(target) = target {
                        add_link(&mut links, &report.prefix, page, owner, target, relation, None);
                    }
                    if let Ok(child) = resolved.as_dict() {
                        actions.push((target.unwrap_or(owner), child, depth + 1));
                    }
                }
            }
        }
    }
    links
}

pub(super) fn build(
    report: &mut Report, doc: &Document, page_sources: &BTreeMap<u32, Vec<ObjectId>>,
    draws: &BTreeMap<ObjectId, Vec<Vec<u8>>>, structural: &BTreeSet<ObjectId>,
) {
    let links = collect_links(report, doc, page_sources, draws);
    let mut pages = BTreeMap::<String, BTreeSet<u32>>::new();
    for (page, id) in doc.get_pages() {
        pages.entry(format!("{}{}", report.prefix, label(id))).or_default().insert(page);
    }
    for link in &links {
        pages.entry(link.target.clone()).or_default().insert(link.page);
        pages.entry(link.owner.clone()).or_default().insert(link.page);
    }
    let mut spans = BTreeMap::<&str, Vec<usize>>::new();
    let mut decoded = BTreeMap::<&str, Vec<usize>>::new();
    let mut findings = BTreeMap::<&str, Vec<usize>>::new();
    for (i, span) in report.spans.iter().enumerate() {spans.entry(&span.source).or_default().push(i);}
    for (i, (source, _)) in report.decoded.iter().enumerate() {decoded.entry(source).or_default().push(i);}
    for (i, finding) in report.findings.iter().enumerate() {findings.entry(&finding.source).or_default().push(i);}
    let mut objects = Vec::new();
    for (&id, object) in &doc.objects {
        let source = format!("{}{}", report.prefix, label(id));
        let (offset, container) = location(doc, id);
        let role = if structural.contains(&id) {"xref"}
            else if object.as_dict().is_ok_and(|d| d.has_type(b"Page")) {"page"}
            else if object.as_dict().is_ok_and(|d| d.has_type(b"Sig")) {"signature"}
            else if object.as_stream().is_ok() {"stream"}
            else {"object"};
        objects.push(PdfObject {
            number:id.0, generation:id.1, role, offset, container,
            pages: pages.remove(&source).unwrap_or_default().into_iter().collect(),
            text_spans: spans.remove(source.as_str()).unwrap_or_default(),
            decoded_entries: decoded.remove(source.as_str()).unwrap_or_default(),
            findings: findings.remove(source.as_str()).unwrap_or_default(), source,
        });
    }
    report.pdf_objects.extend(objects);
    report.pdf_links.extend(links);
}

pub(super) fn compare(report: &Report, coverage: &mut SignatureCoverage, prior: &Report, old: &Document, current: &Document) {
    let belongs = |source: &str| source.strip_prefix(&report.prefix).is_some_and(|s| s.starts_with("object ") && !s.contains("!/"));
    let before = prior.pdf_links.iter().filter(|l| belongs(&l.owner)).collect::<BTreeSet<_>>();
    let after = report.pdf_links.iter().filter(|l| belongs(&l.owner)).collect::<BTreeSet<_>>();
    coverage.added_links = after.difference(&before).map(|link| (*link).clone()).collect();
    coverage.removed_links = before.difference(&after).map(|link| (*link).clone()).collect();
    let previous = prior.pdf_objects.iter().filter(|o| belongs(&o.source)).map(|o| ((o.number,o.generation),o)).collect::<BTreeMap<_,_>>();
    let current_map = report.pdf_objects.iter().filter(|o| belongs(&o.source)).map(|o| ((o.number,o.generation),o)).collect::<BTreeMap<_,_>>();
    let ids = previous.keys().chain(current_map.keys()).copied().collect::<BTreeSet<_>>();
    for id in ids {
        let a = previous.get(&id);
        let b = current_map.get(&id);
        let state = match (a,b) {
            (None,Some(_)) => "added",
            (Some(_),None) => "removed",
            (Some(_),Some(_)) if old.objects.get(&id) != current.objects.get(&id) => "modified",
            (Some(x),Some(y)) if x.offset != y.offset || x.container != y.container => "rewritten",
            (Some(x),Some(y)) if x.offset.is_some() && x.offset == y.offset => "present_in_revision",
            _ => "location_unknown",
        };
        coverage.object_revisions.push(ObjectRevision {
            source:format!("{}{}", report.prefix,label(id)), object_state:state,
            pages_before:a.map(|o| o.pages.clone()).unwrap_or_default(),
            pages_after:b.map(|o| o.pages.clone()).unwrap_or_default(),
            offset_before:a.and_then(|o| o.offset), offset_after:b.and_then(|o| o.offset),
        });
    }
}
