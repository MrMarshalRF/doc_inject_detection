//! Local XMLDSig references. Only a small, explicit transform profile is
//! implemented. This module never resolves files, URLs or external entities.
use super::{xml_signature as xml, Report};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::BTreeMap;
use std::io::{Cursor, Read};

const OPC: &str = "http://schemas.openxmlformats.org/package/2006/digital-signature";
const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const TRANSFORM: &str = "http://schemas.openxmlformats.org/package/2006/RelationshipTransform";

fn parse(text: &str) -> Option<Document<'_>> {
    if text.len() > 1024 * 1024 || text.matches("xmlns").take(129).count() > 128 {
        return None;
    }
    Document::parse_with_options(text, ParsingOptions { nodes_limit: 16384, ..Default::default() }).ok()
}

fn canonical_mode(method: &str) -> Option<bool> {
    match method {
        xml::C14N => Some(false),
        xml::EXCLUSIVE => Some(true),
        _ => None,
    }
}

/// For OPC the selected relationship records are sorted by Id, with the
/// implicit Internal TargetMode materialized before canonicalization.
fn relationships(text: &str, selector: Node<'_, '_>) -> Option<Vec<u8>> {
    let doc = parse(text)?;
    let root = doc.root_element();
    if !root.has_tag_name((REL, "Relationships")) || root.attributes().len() != 0 {return None;}
    let mut ids = Vec::new();
    let mut types = Vec::new();
    for item in selector.children().filter(|n| n.is_element()) {
        if item.attributes().len() != 1 || item.children().any(|n| n.is_element()) {return None;}
        if item.has_tag_name((OPC, "RelationshipReference")) {ids.push(item.attribute("SourceId")?);}
        else if item.has_tag_name((OPC, "RelationshipsGroupReference")) {types.push(item.attribute("SourceType")?);}
        else {return None;}
    }
    if ids.is_empty() && types.is_empty() {return None;}
    let mut records = BTreeMap::new();
    for rel in root.children().filter(|n| n.is_element()) {
        if !rel.has_tag_name((REL, "Relationship")) || rel.children().any(|n| n.is_element()) ||
            rel.attributes().any(|a| a.namespace().is_some() || !matches!(a.name(), "Id"|"Target"|"TargetMode"|"Type")) {
            return None;
        }
        let id = rel.attribute("Id")?;
        let kind = rel.attribute("Type")?;
        let mode = rel.attribute("TargetMode").unwrap_or("Internal");
        if !matches!(mode, "Internal"|"External") {return None;}
        if records.insert(id, (rel.attribute("Target")?, mode, kind)).is_some() {return None;}
    }
    let mut result = format!("<Relationships xmlns=\"{REL}\">");
    for (id, (target, mode, kind)) in records {
        if !ids.contains(&id) && !types.contains(&kind) {continue;}
        result.push_str("<Relationship");
        for (name, value) in [("Id",id),("Target",target),("TargetMode",mode),("Type",kind)] {
            result.push(' ');
            result.push_str(name);
            result.push_str("=\"");
            xml::escape(&mut result, value, true);
            result.push('"');
        }
        result.push_str("></Relationship>");
        if result.len() > 2 * 1024 * 1024 {return None;}
    }
    result.push_str("</Relationships>");
    Some(result.into_bytes())
}

pub(super) struct Context<'a> {
    xml: &'a str,
    document: Document<'a>,
}

impl<'a> Context<'a> {
    pub fn new(data: &'a [u8]) -> Option<Self> {
        let xml = std::str::from_utf8(data).ok()?;
        Some(Self {xml, document: parse(xml)?})
    }

    pub fn signature(&self, index: usize) -> Option<Node<'_, 'a>> {
        self.document.descendants().filter(|n| n.has_tag_name((xml::DS, "Signature"))).nth(index)
    }

    pub fn references_match(&self, index: usize, uris: &[&str]) -> bool {
        let Some(signature) = self.signature(index) else {return false};
        let references = signature.descendants().filter(|n| n.is_element() && n.tag_name().name() == "Reference").collect::<Vec<_>>();
        references.len() == uris.len() && references.iter().zip(uris).all(|(node, uri)| {
            node.has_tag_name((xml::DS, "Reference")) && node.attribute("URI") == Some(*uri)
        })
    }

    pub fn resolve(
        &self, index: usize, position: usize, uri: &str, algorithms: &[String],
        report: &mut Report, zip: &mut zip::ZipArchive<Cursor<&[u8]>>, path: Option<&str>,
    ) -> Option<Vec<u8>> {
        let sig = self.signature(index)?;
        let reference = sig.descendants().filter(|n| n.has_tag_name((xml::DS, "Reference"))).nth(position)?;
        if reference.attribute("URI")? != uri {return None;}
        let transforms = reference.children().find(|n| n.has_tag_name((xml::DS, "Transforms")))
            .map(|n| n.children().filter(|t| t.is_element()).collect::<Vec<_>>()).unwrap_or_default();
        if transforms.len() != algorithms.len() || transforms.iter().zip(algorithms).any(|(t,a)|
            !t.has_tag_name((xml::DS, "Transform")) || t.attribute("Algorithm") != Some(a.as_str())) {return None;}
        if let Some(id) = uri.strip_prefix('#') {
            if id.is_empty() || transforms.len() > 1 {return None;}
            let exclusive = if let Some(t) = transforms.first() {
                if t.children().any(|n| n.is_element()) {return None;}
                canonical_mode(t.attribute("Algorithm")?)?
            } else {false};
            let mut matching = self.document.descendants().filter(|n| n.is_element() &&
                n.attributes().any(|a| matches!(a.name(), "Id"|"ID"|"id") && a.value() == id));
            let node = matching.next()?;
            if matching.next().is_some() || !node.ancestors().any(|n| n == sig) ||
                !matches!(node.tag_name().name(), "Object" | "Manifest" | "SignatureProperties") ||
                node.tag_name().namespace() != Some(xml::DS) {return None;}
            let bytes = xml::canonical(node, self.xml, exclusive)?;
            report.charge(bytes.len()).ok()?;
            return Some(bytes);
        }
        let path = path?;
        let mut entry = zip.by_name(path).ok()?;
        if entry.size() > 1024 * 1024 || entry.size() > report.remaining as u64 {return None;}
        let mut data = Vec::new();
        entry.by_ref().take(1024 * 1024 + 1).read_to_end(&mut data).ok()?;
        report.charge(data.len()).ok()?;
        let text = std::str::from_utf8(&data).ok()?;
        match transforms.as_slice() {
            [t] if !t.children().any(|n| n.is_element()) => {
                let doc = parse(text)?;
                xml::canonical(doc.root_element(), text, canonical_mode(t.attribute("Algorithm")?)?)
            }
            [t, canon] if path.ends_with(".rels") && t.attribute("Algorithm") == Some(TRANSFORM)
                && canon.attribute("Algorithm") == Some(xml::C14N) && !canon.children().any(|n| n.is_element()) => {
                relationships(text, *t)
            }
            _ => None,
        }
    }

    // A Manifest declaration only contributes to verified coverage if its
    // containing Object (or the Manifest itself) matched a direct digest.
    pub fn manifest_bound(&self, index: usize, position: usize, verified_ids: &[String]) -> bool {
        let Some(sig) = self.signature(index) else {return false};
        let Some(reference) = sig.descendants().filter(|n| n.has_tag_name((xml::DS, "Reference"))).nth(position) else {return false};
        reference.ancestors().take_while(|n| *n != sig).any(|n| {
            (n.has_tag_name((xml::DS,"Object")) || n.has_tag_name((xml::DS,"Manifest"))) &&
                n.attribute("Id").is_some_and(|id| verified_ids.iter().any(|v| v == id))
        })
    }
}
